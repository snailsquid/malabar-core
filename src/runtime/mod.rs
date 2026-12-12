use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{
    DateTime, Datelike, LocalResult, NaiveDateTime, Offset, SecondsFormat, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;
use rquickjs::{Context, Ctx, Function, Module, Object, Promise, Runtime, Value, WriteOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

use crate::http_guard::{HttpRequest, HttpResponse};
use crate::types::{
    LoadedPlugin, OutboundMedia, PlatformCapability, PluginManifest, Role, RoomKind, SandboxLimits,
};
use crate::{CoreError, Result};

const MAX_BYTECODE_CACHE_ENTRIES: usize = 256;
const QUICKJS_STACK_LIMIT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplyOptions {
    #[serde(default, rename = "replyTo")]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default)]
    pub media: Option<OutboundMedia>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindSessionOptions {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(default, rename = "onlyUserId")]
    pub only_user_id: Option<String>,
    #[serde(default, rename = "singleUse")]
    pub single_use: bool,
    #[serde(default = "default_session_ttl", rename = "ttlSeconds")]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub mentions: Vec<String>,
}

fn default_session_ttl() -> u64 {
    3600
}

#[async_trait]
pub trait PluginHostBridge: Send + Sync {
    async fn reply(&self, text: String, opts: ReplyOptions) -> Result<Option<String>>;

    async fn reply_and_bind(
        &self,
        text: String,
        opts: BindSessionOptions,
    ) -> Result<Option<String>>;

    async fn react(&self, message_id: String, emoji: String) -> Result<()>;

    async fn delete_message(&self, message_id: String) -> Result<()>;

    async fn send_poll(
        &self,
        question: String,
        options: Vec<String>,
        allow_multiple: bool,
    ) -> Result<Option<String>>;

    async fn send_dm(&self, user_id: String, text: String) -> Result<()>;

    async fn store_get(&self, key: String) -> Result<Option<JsonValue>>;
    async fn store_set(
        &self,
        key: String,
        value: JsonValue,
        ttl_seconds: Option<u64>,
    ) -> Result<()>;
    async fn store_delete(&self, key: String) -> Result<()>;
    async fn store_list_keys(&self, prefix: Option<String>) -> Result<Vec<String>>;

    async fn schedule_after(
        &self,
        delay_seconds: u64,
        name: String,
        payload: JsonValue,
        max_delay_seconds: Option<u64>,
    ) -> Result<String>;

    async fn schedule_at(
        &self,
        iso_timestamp: String,
        name: String,
        payload: JsonValue,
        max_delay_seconds: Option<u64>,
    ) -> Result<String>;

    async fn schedule_cron(&self, expr: String, name: String, payload: JsonValue)
    -> Result<String>;

    async fn schedule_cancel(&self, job_id: String) -> Result<bool>;
    async fn schedule_list(&self) -> Result<Vec<JsonValue>>;

    async fn http_fetch(&self, req: HttpRequest) -> Result<HttpResponse>;
}

#[derive(Debug, Clone, Serialize)]
pub struct InvocationContext {
    pub plugin_id: String,
    pub room_id: String,
    pub room_kind: RoomKind,
    pub prefix: String,
    pub timezone: String,
    pub utc_offset_minutes: i32,
    pub sender: Option<SenderMeta>,
    pub message: Option<JsonValue>,
    pub config: HashMap<String, JsonValue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SenderMeta {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub is_admin: bool,
}

#[derive(Debug, Clone)]
pub enum PluginInvocation {
    Command {
        name: String,
        args: String,
        argv: Vec<String>,
    },
    Reply {
        session_id: String,
        message: JsonValue,
    },
    Schedule {
        job_id: String,
        name: String,
        payload: JsonValue,
    },
    Hook {
        hook_name: String,
        event: JsonValue,
    },
    Migrate {
        from_version: String,
    },
}

type BytecodeCache = HashMap<String, ([u8; 32], Arc<Vec<u8>>)>;

pub struct PluginRuntime {
    bytecode_cache: RwLock<BytecodeCache>,
}

impl Default for PluginRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginRuntime {
    pub fn new() -> Self {
        Self {
            bytecode_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.bytecode_cache.write() {
            guard.clear();
        }
    }

    pub async fn get_or_compile(
        &self,
        plugin: &LoadedPlugin,
        limits: SandboxLimits,
    ) -> Result<Arc<Vec<u8>>> {
        let mut hasher = Sha256::new();
        hasher.update(plugin.source_js.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();

        if let Ok(guard) = self.bytecode_cache.read()
            && let Some((cached_hash, cached_bytes)) = guard.get(&plugin.manifest.id)
            && *cached_hash == hash
        {
            return Ok(Arc::clone(cached_bytes));
        }

        let plugin_id = plugin.manifest.id.clone();
        let source_js = plugin.source_js.clone();
        let bytecode = tokio::task::spawn_blocking(move || {
            compile_module_bytecode(&plugin_id, &source_js, limits)
        })
        .await
        .map_err(|e| CoreError::PluginRuntime(format!("compiler worker panicked: {e}")))??;

        let arc_bytes = Arc::new(bytecode);
        if let Ok(mut guard) = self.bytecode_cache.write() {
            if guard.len() >= MAX_BYTECODE_CACHE_ENTRIES
                && !guard.contains_key(&plugin.manifest.id)
                && let Some(evict_key) = guard.keys().next().cloned()
            {
                guard.remove(&evict_key);
            }
            guard.insert(plugin.manifest.id.clone(), (hash, Arc::clone(&arc_bytes)));
        }
        Ok(arc_bytes)
    }

    pub async fn execute(
        &self,
        plugin: &LoadedPlugin,
        invocation: PluginInvocation,
        inv_ctx: InvocationContext,
        limits: SandboxLimits,
        bridge: Arc<dyn PluginHostBridge>,
    ) -> Result<JsonValue> {
        let bytecode = self.get_or_compile(plugin, limits).await?;
        let manifest = plugin.manifest.clone();
        let tokio_handle = tokio::runtime::Handle::current();

        tokio::task::spawn_blocking(move || {
            execute_in_fresh_sandbox(
                &manifest,
                &bytecode,
                invocation,
                inv_ctx,
                limits,
                bridge,
                tokio_handle,
            )
        })
        .await
        .map_err(|e| CoreError::PluginRuntime(format!("sandbox worker panicked: {e}")))?
    }
}

fn compile_module_bytecode(
    plugin_id: &str,
    source_js: &str,
    limits: SandboxLimits,
) -> Result<Vec<u8>> {
    let rt = Runtime::new()
        .map_err(|e| CoreError::PluginRuntime(format!("init quickjs compiler: {e}")))?;
    rt.set_memory_limit(limits.memory_bytes);
    rt.set_max_stack_size(QUICKJS_STACK_LIMIT_BYTES);

    let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms.max(1));
    let timed_out = Arc::new(AtomicBool::new(false));
    let timed_out_irq = Arc::clone(&timed_out);
    rt.set_interrupt_handler(Some(Box::new(move || {
        let expired = Instant::now() >= deadline;
        if expired {
            timed_out_irq.store(true, Ordering::SeqCst);
        }
        expired
    })));

    let ctx = Context::full(&rt)
        .map_err(|e| CoreError::PluginRuntime(format!("init compiler context: {e}")))?;
    let res = ctx.with(|ctx| {
        let module = Module::declare(ctx.clone(), format!("{plugin_id}.js"), source_js)
            .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))?;
        module
            .write(WriteOptions::default())
            .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))
    });
    if timed_out.load(Ordering::SeqCst) {
        return Err(CoreError::PluginTimeout(limits.timeout_ms));
    }
    res
}

fn execute_in_fresh_sandbox(
    manifest: &PluginManifest,
    bytecode: &[u8],
    invocation: PluginInvocation,
    inv_ctx: InvocationContext,
    limits: SandboxLimits,
    bridge: Arc<dyn PluginHostBridge>,
    tokio_handle: tokio::runtime::Handle,
) -> Result<JsonValue> {
    let rt = Runtime::new()
        .map_err(|e| CoreError::PluginRuntime(format!("init quickjs runtime: {e}")))?;
    rt.set_memory_limit(limits.memory_bytes);
    rt.set_max_stack_size(QUICKJS_STACK_LIMIT_BYTES);

    let now = Instant::now();
    let wall_ms = limits.max_wall_clock_ms.max(limits.timeout_ms).max(1);
    let wall_deadline = now + Duration::from_millis(wall_ms);
    let cpu_deadline = Arc::new(Mutex::new(
        (now + Duration::from_millis(limits.timeout_ms.max(1))).min(wall_deadline),
    ));
    let timed_out = Arc::new(AtomicBool::new(false));
    let http_calls = Arc::new(AtomicUsize::new(0));
    let outbound_calls = Arc::new(AtomicUsize::new(0));

    let cpu_deadline_for_irq = Arc::clone(&cpu_deadline);
    let timed_out_for_irq = Arc::clone(&timed_out);
    rt.set_interrupt_handler(Some(Box::new(move || {
        let now = Instant::now();
        let cpu_expired = cpu_deadline_for_irq
            .lock()
            .map(|d| now >= *d)
            .unwrap_or(true);
        let expired = cpu_expired || now >= wall_deadline;
        if expired {
            timed_out_for_irq.store(true, Ordering::SeqCst);
        }
        expired
    })));

    let ctx = Context::full(&rt)
        .map_err(|e| CoreError::PluginRuntime(format!("init quickjs context: {e}")))?;

    let manifest_for_host = manifest.clone();
    let default_timezone_for_host = inv_ctx.timezone.clone();
    let cpu_deadline_for_host = Arc::clone(&cpu_deadline);
    let timed_out_for_host = Arc::clone(&timed_out);
    let http_calls_for_host = Arc::clone(&http_calls);
    let outbound_calls_for_host = Arc::clone(&outbound_calls);

    let result = ctx.with(|ctx| -> Result<JsonValue> {
        let host_call = Function::new(
            ctx.clone(),
            move |op: String, payload_json: String| -> rquickjs::Result<String> {
                let remaining = wall_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || timed_out_for_host.load(Ordering::SeqCst) {
                    timed_out_for_host.store(true, Ordering::SeqCst);
                    let env = json!({
                        "ok": false,
                        "error": format!("plugin execution timed out after {wall_ms}ms")
                    });
                    return Ok(env.to_string());
                }

                if op == "http.fetch" {
                    let prev = http_calls_for_host.fetch_add(1, Ordering::SeqCst);
                    if prev >= limits.max_http_requests {
                        let env = json!({
                            "ok": false,
                            "error": format!(
                                "per-invocation HTTP request cap ({}) exceeded",
                                limits.max_http_requests
                            )
                        });
                        return Ok(env.to_string());
                    }
                } else if is_outbound_action_op(&op) {
                    let prev = outbound_calls_for_host.fetch_add(1, Ordering::SeqCst);
                    if prev >= limits.max_outbound_actions {
                        let env = json!({
                            "ok": false,
                            "error": format!(
                                "per-invocation outbound action cap ({}) exceeded",
                                limits.max_outbound_actions
                            )
                        });
                        return Ok(env.to_string());
                    }
                }

                let payload: JsonValue =
                    serde_json::from_str(&payload_json).unwrap_or(JsonValue::Null);
                let io_start = Instant::now();
                let res = tokio_handle.block_on(async {
                    tokio::time::timeout(
                        remaining,
                        dispatch_host_op(
                            &manifest_for_host,
                            &default_timezone_for_host,
                            bridge.as_ref(),
                            &op,
                            payload,
                        ),
                    )
                    .await
                });

                let op_result = match res {
                    Ok(inner) => inner,
                    Err(_) => {
                        timed_out_for_host.store(true, Ordering::SeqCst);
                        Err(CoreError::PluginTimeout(wall_ms))
                    }
                };

                if op == "http.fetch"
                    && let Ok(mut d) = cpu_deadline_for_host.lock()
                {
                    let wait = io_start
                        .elapsed()
                        .min(Duration::from_millis(limits.http_timeout_ms));
                    *d = (*d + wait).min(wall_deadline);
                }

                let envelope = match op_result {
                    Ok(val) => json!({ "ok": true, "value": val }),
                    Err(err) => json!({ "ok": false, "error": err.to_string() }),
                };
                Ok(envelope.to_string())
            },
        )
        .map_err(|e| format_js_error(&ctx, e, "bridge setup error"))?;

        let capabilities = json!({
            "sendText": manifest.requires.platform.contains(&PlatformCapability::SendText),
            "reply": manifest.requires.platform.contains(&PlatformCapability::Reply),
            "store": manifest.requires.store,
            "scheduler": manifest.requires.scheduler,
            "http": !manifest.requires.http.is_empty(),
            "reactions": manifest.requires.platform.contains(&PlatformCapability::Reactions),
            "deleteMessage": manifest.requires.platform.contains(&PlatformCapability::DeleteMessage),
            "polls": manifest.requires.platform.contains(&PlatformCapability::Polls),
            "dmInitiate": manifest.requires.platform.contains(&PlatformCapability::DmInitiate),
        });
        let meta_json = serde_json::to_string(&inv_ctx)
            .map_err(|e| CoreError::PluginRuntime(format!("serialize ctx meta: {e}")))?;
        let caps_json = capabilities.to_string();

        let builder_fn: Function = ctx
            .eval(CTX_BUILDER_JS)
            .map_err(|e| format_js_error(&ctx, e, "ctx builder eval error"))?;
        let plugin_ctx: Object = builder_fn
            .call((host_call, meta_json, caps_json))
            .map_err(|e| format_js_error(&ctx, e, "ctx builder call error"))?;

        // SAFETY: `bytecode` was just produced by QuickJS `Module::write` in this same process/version.
        let module = unsafe { Module::load(ctx.clone(), bytecode) }
            .map_err(|e| format_js_error(&ctx, e, "bytecode load error"))?;
        let (evaluated, eval_promise) = module
            .eval()
            .map_err(|e| format_js_error(&ctx, e, "module eval error"))?;
        drive_promise(&ctx, eval_promise, &timed_out, limits.timeout_ms)?;

        let plugin_obj: Object = evaluated.get("default").map_err(|_| {
            CoreError::PluginRuntime(format!(
                "plugin '{}' must export a default object (`export default {{ ... }}`)",
                manifest.id
            ))
        })?;

        let ret_val: Value = match invocation {
            PluginInvocation::Command { name, args, argv } => {
                let commands: Object = plugin_obj.get("commands").map_err(|_| {
                    CoreError::PluginRuntime(format!(
                        "plugin '{}' is missing `commands` object",
                        manifest.id
                    ))
                })?;
                let handler: Function = commands.get(name.as_str()).map_err(|_| {
                    CoreError::PluginRuntime(format!(
                        "plugin '{}' does not implement command handler '{}'",
                        manifest.id, name
                    ))
                })?;
                let argv_js = ctx
                    .json_parse(serde_json::to_string(&argv).unwrap_or_else(|_| "[]".into()))
                    .map_err(|e| format_js_error(&ctx, e, "argv parse error"))?;
                handler
                    .call((plugin_ctx, args, argv_js))
                    .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))?
            }
            PluginInvocation::Reply {
                session_id,
                message,
            } => {
                let handler: Function = plugin_obj.get("onReply").map_err(|_| {
                    CoreError::PluginRuntime(format!(
                        "plugin '{}' does not implement `onReply(ctx, session, message)`",
                        manifest.id
                    ))
                })?;
                let session_js = ctx
                    .json_parse(json!({ "id": session_id }).to_string())
                    .map_err(|e| format_js_error(&ctx, e, "session parse error"))?;
                let msg_js = ctx
                    .json_parse(message.to_string())
                    .map_err(|e| format_js_error(&ctx, e, "message parse error"))?;
                handler
                    .call((plugin_ctx, session_js, msg_js))
                    .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))?
            }
            PluginInvocation::Schedule {
                job_id,
                name,
                payload,
            } => {
                let handler: Function = plugin_obj.get("onSchedule").map_err(|_| {
                    CoreError::PluginRuntime(format!(
                        "plugin '{}' does not implement `onSchedule(ctx, job)`",
                        manifest.id
                    ))
                })?;
                let job_js = ctx
                    .json_parse(
                        json!({ "id": job_id, "name": name, "payload": payload }).to_string(),
                    )
                    .map_err(|e| format_js_error(&ctx, e, "job parse error"))?;
                handler
                    .call((plugin_ctx, job_js))
                    .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))?
            }
            PluginInvocation::Hook { hook_name, event } => {
                let maybe_handler: Option<Function> = plugin_obj.get(hook_name.as_str()).ok();
                let Some(handler) = maybe_handler else {
                    return Ok(JsonValue::Null);
                };
                let ev_js = ctx
                    .json_parse(event.to_string())
                    .map_err(|e| format_js_error(&ctx, e, "event parse error"))?;
                handler
                    .call((plugin_ctx, ev_js))
                    .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))?
            }
            PluginInvocation::Migrate { from_version } => {
                let maybe_handler: Option<Function> = plugin_obj.get("migrate").ok();
                let Some(handler) = maybe_handler else {
                    return Err(CoreError::PluginRuntime(format!(
                        "plugin '{}' does not export `migrate(ctx, fromVersion)`",
                        manifest.id
                    )));
                };
                handler
                    .call((plugin_ctx, from_version))
                    .map_err(|e| check_timeout_or_err(&ctx, e, &timed_out, limits.timeout_ms))?
            }
        };

        let final_val = if let Some(promise) = ret_val.as_promise().cloned() {
            drive_promise(&ctx, promise, &timed_out, limits.timeout_ms)?
        } else {
            ctx.drain_jobs()
                .map_err(|e| CoreError::PluginRuntime(format!("pending job failed: {e:?}")))?;
            ret_val
        };

        js_value_to_json(&ctx, final_val)
    });

    if timed_out.load(Ordering::SeqCst) {
        let reported_ms = if Instant::now() >= wall_deadline {
            wall_ms
        } else {
            limits.timeout_ms
        };
        return Err(CoreError::PluginTimeout(reported_ms));
    }
    result
}

fn is_outbound_action_op(op: &str) -> bool {
    matches!(
        op,
        "reply" | "replyAndBind" | "react" | "deleteMessage" | "sendPoll" | "sendDm"
    )
}

fn drive_promise<'js>(
    ctx: &Ctx<'js>,
    promise: Promise<'js>,
    timed_out: &AtomicBool,
    timeout_ms: u64,
) -> Result<Value<'js>> {
    loop {
        if timed_out.load(Ordering::SeqCst) {
            return Err(CoreError::PluginTimeout(timeout_ms));
        }
        match promise.state() {
            rquickjs::promise::PromiseState::Pending => {
                ctx.drain_jobs().map_err(|e| {
                    if timed_out.load(Ordering::SeqCst) {
                        CoreError::PluginTimeout(timeout_ms)
                    } else {
                        CoreError::PluginRuntime(format!("async job rejected: {e:?}"))
                    }
                })?;
                if matches!(promise.state(), rquickjs::promise::PromiseState::Pending) {
                    return Err(CoreError::PluginRuntime(
                        "plugin returned an unresolved promise".into(),
                    ));
                }
            }
            rquickjs::promise::PromiseState::Resolved => {
                return promise
                    .result::<Value<'js>>()
                    .ok_or_else(|| CoreError::PluginRuntime("missing resolved value".into()))?
                    .map_err(|e| check_timeout_or_err(ctx, e, timed_out, timeout_ms));
            }
            rquickjs::promise::PromiseState::Rejected => {
                let err = promise
                    .result::<Value<'js>>()
                    .and_then(std::result::Result::err);
                return Err(match err {
                    Some(e) => check_timeout_or_err(ctx, e, timed_out, timeout_ms),
                    None => CoreError::PluginRuntime("promise rejected".into()),
                });
            }
        }
    }
}

fn js_value_to_json<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> Result<JsonValue> {
    if val.is_undefined() || val.is_null() {
        return Ok(JsonValue::Null);
    }
    match ctx.json_stringify(val) {
        Ok(Some(s)) => {
            let text = s
                .to_string()
                .map_err(|e| CoreError::PluginRuntime(format!("utf8 error: {e}")))?;
            serde_json::from_str(&text)
                .map_err(|e| CoreError::PluginRuntime(format!("json parse error: {e}")))
        }
        Ok(None) => Ok(JsonValue::Null),
        Err(e) => Err(format_js_error(ctx, e, "result serialization error")),
    }
}

fn check_timeout_or_err(
    ctx: &Ctx<'_>,
    err: rquickjs::Error,
    timed_out: &AtomicBool,
    timeout_ms: u64,
) -> CoreError {
    if timed_out.load(Ordering::SeqCst) {
        CoreError::PluginTimeout(timeout_ms)
    } else {
        format_js_error(ctx, err, "runtime error")
    }
}

fn format_js_error(ctx: &Ctx<'_>, err: rquickjs::Error, label: &str) -> CoreError {
    if matches!(err, rquickjs::Error::Exception) {
        let caught = ctx.catch();
        if let Some(exc) = caught.as_exception() {
            let msg = exc.message().unwrap_or_else(|| "JS exception".into());
            if let Some(stack) = exc.stack() {
                let first_line = stack.lines().next().unwrap_or_default().trim();
                if !first_line.is_empty() {
                    return CoreError::PluginRuntime(format!("{label}: {msg} ({first_line})"));
                }
            }
            return CoreError::PluginRuntime(format!("{label}: {msg}"));
        }
        if let Ok(Some(s)) = ctx.json_stringify(caught)
            && let Ok(text) = s.to_string()
        {
            return CoreError::PluginRuntime(format!("{label}: {text}"));
        }
    }
    CoreError::PluginRuntime(format!("{label}: {err}"))
}

fn ensure_platform_cap(manifest: &PluginManifest, cap: PlatformCapability) -> Result<()> {
    if !manifest.requires.platform.contains(&cap) {
        return Err(CoreError::CapabilityMissing(format!(
            "plugin must declare `{cap}` in requires.platform"
        )));
    }
    Ok(())
}

async fn dispatch_host_op(
    manifest: &PluginManifest,
    default_timezone: &str,
    bridge: &dyn PluginHostBridge,
    op: &str,
    payload: JsonValue,
) -> Result<JsonValue> {
    match op {
        "reply" => {
            ensure_platform_cap(manifest, PlatformCapability::SendText)?;
            let text = payload["text"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("reply requires string `text`".into()))?
                .to_string();
            let opts: ReplyOptions = if payload.get("opts").is_some_and(|v| !v.is_null()) {
                serde_json::from_value(payload["opts"].clone())
                    .map_err(|e| CoreError::PluginRuntime(format!("invalid reply opts: {e}")))?
            } else {
                ReplyOptions::default()
            };
            if opts.reply_to.is_some() {
                ensure_platform_cap(manifest, PlatformCapability::Reply)?;
            }
            if !opts.mentions.is_empty() {
                ensure_platform_cap(manifest, PlatformCapability::Mentions)?;
            }
            if opts.media.is_some() {
                ensure_platform_cap(manifest, PlatformCapability::MediaSend)?;
            }
            let msg_id = bridge.reply(text, opts).await?;
            Ok(json!(msg_id))
        }
        "replyAndBind" => {
            ensure_platform_cap(manifest, PlatformCapability::SendText)?;
            ensure_platform_cap(manifest, PlatformCapability::Reply)?;
            let text = payload["text"]
                .as_str()
                .ok_or_else(|| {
                    CoreError::PluginRuntime("replyAndBind requires string `text`".into())
                })?
                .to_string();
            let opts: BindSessionOptions = serde_json::from_value(payload["opts"].clone())
                .map_err(|e| CoreError::PluginRuntime(format!("invalid bind options: {e}")))?;
            if opts.session_id.trim().is_empty() {
                return Err(CoreError::PluginRuntime(
                    "replyAndBind requires a non-empty `sessionId`".into(),
                ));
            }
            if !opts.mentions.is_empty() {
                ensure_platform_cap(manifest, PlatformCapability::Mentions)?;
            }
            let session_id = opts.session_id.clone();
            let msg_id = bridge.reply_and_bind(text, opts).await?;
            Ok(json!({ "messageId": msg_id, "sessionId": session_id }))
        }
        "react" => {
            ensure_platform_cap(manifest, PlatformCapability::Reactions)?;
            let message_id = payload["messageId"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("react requires `messageId`".into()))?
                .to_string();
            let emoji = payload["emoji"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("react requires `emoji`".into()))?
                .to_string();
            bridge.react(message_id, emoji).await?;
            Ok(JsonValue::Null)
        }
        "deleteMessage" => {
            ensure_platform_cap(manifest, PlatformCapability::DeleteMessage)?;
            let message_id = payload["messageId"]
                .as_str()
                .ok_or_else(|| {
                    CoreError::PluginRuntime("deleteMessage requires `messageId`".into())
                })?
                .to_string();
            bridge.delete_message(message_id).await?;
            Ok(JsonValue::Null)
        }
        "sendPoll" => {
            ensure_platform_cap(manifest, PlatformCapability::Polls)?;
            let question = payload["question"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("sendPoll requires `question`".into()))?
                .to_string();
            let options: Vec<String> = serde_json::from_value(payload["options"].clone())
                .map_err(|e| CoreError::PluginRuntime(format!("invalid poll options: {e}")))?;
            let allow_multiple = payload["allowMultiple"].as_bool().unwrap_or(false);
            let msg_id = bridge.send_poll(question, options, allow_multiple).await?;
            Ok(json!(msg_id))
        }
        "sendDm" => {
            ensure_platform_cap(manifest, PlatformCapability::DmInitiate)?;
            let user_id = payload["userId"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("sendDm requires `userId`".into()))?
                .to_string();
            let text = payload["text"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("sendDm requires `text`".into()))?
                .to_string();
            bridge.send_dm(user_id, text).await?;
            Ok(JsonValue::Null)
        }
        "store.get" => {
            ensure_store(manifest)?;
            let key = payload["key"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("store.get requires `key`".into()))?
                .to_string();
            Ok(bridge.store_get(key).await?.unwrap_or(JsonValue::Null))
        }
        "store.set" => {
            ensure_store(manifest)?;
            let key = payload["key"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("store.set requires `key`".into()))?
                .to_string();
            let value = payload.get("value").cloned().unwrap_or(JsonValue::Null);
            let ttl_seconds = payload["ttlSeconds"].as_u64();
            bridge.store_set(key, value, ttl_seconds).await?;
            Ok(JsonValue::Null)
        }
        "store.delete" => {
            ensure_store(manifest)?;
            let key = payload["key"]
                .as_str()
                .ok_or_else(|| CoreError::PluginRuntime("store.delete requires `key`".into()))?
                .to_string();
            bridge.store_delete(key).await?;
            Ok(JsonValue::Null)
        }
        "store.listKeys" => {
            ensure_store(manifest)?;
            let prefix = payload["prefix"].as_str().map(ToString::to_string);
            let keys = bridge.store_list_keys(prefix).await?;
            Ok(json!(keys))
        }
        "schedule.after" => {
            ensure_scheduler(manifest)?;
            let delay_seconds = payload["delaySeconds"].as_u64().ok_or_else(|| {
                CoreError::InvalidSchedule("schedule.after requires `delaySeconds`".into())
            })?;
            let name = payload["name"]
                .as_str()
                .ok_or_else(|| CoreError::InvalidSchedule("schedule.after requires `name`".into()))?
                .to_string();
            let job_payload = payload.get("payload").cloned().unwrap_or(JsonValue::Null);
            let max_delay_seconds = payload["maxDelaySeconds"].as_u64();
            let id = bridge
                .schedule_after(delay_seconds, name, job_payload, max_delay_seconds)
                .await?;
            Ok(json!(id))
        }
        "schedule.at" => {
            ensure_scheduler(manifest)?;
            let iso = payload["isoTimestamp"].as_str().ok_or_else(|| {
                CoreError::InvalidSchedule("schedule.at requires `isoTimestamp`".into())
            })?;
            let name = payload["name"]
                .as_str()
                .ok_or_else(|| CoreError::InvalidSchedule("schedule.at requires `name`".into()))?
                .to_string();
            let job_payload = payload.get("payload").cloned().unwrap_or(JsonValue::Null);
            let max_delay_seconds = payload["maxDelaySeconds"].as_u64();
            let id = bridge
                .schedule_at(iso.to_string(), name, job_payload, max_delay_seconds)
                .await?;
            Ok(json!(id))
        }
        "schedule.cron" => {
            ensure_scheduler(manifest)?;
            let expr = payload["expr"]
                .as_str()
                .ok_or_else(|| CoreError::InvalidSchedule("schedule.cron requires `expr`".into()))?
                .to_string();
            let name = payload["name"]
                .as_str()
                .ok_or_else(|| CoreError::InvalidSchedule("schedule.cron requires `name`".into()))?
                .to_string();
            let job_payload = payload.get("payload").cloned().unwrap_or(JsonValue::Null);
            let id = bridge.schedule_cron(expr, name, job_payload).await?;
            Ok(json!(id))
        }
        "schedule.cancel" => {
            ensure_scheduler(manifest)?;
            let job_id = payload["jobId"]
                .as_str()
                .ok_or_else(|| {
                    CoreError::InvalidSchedule("schedule.cancel requires `jobId`".into())
                })?
                .to_string();
            let removed = bridge.schedule_cancel(job_id).await?;
            Ok(json!(removed))
        }
        "schedule.list" => {
            ensure_scheduler(manifest)?;
            let jobs = bridge.schedule_list().await?;
            Ok(json!(jobs))
        }
        "http.fetch" => {
            if manifest.requires.http.is_empty() {
                return Err(CoreError::CapabilityMissing(
                    "plugin did not declare any `requires.http` domains".into(),
                ));
            }
            let req: HttpRequest = serde_json::from_value(payload)
                .map_err(|e| CoreError::HttpRequest(format!("invalid http request: {e}")))?;
            let resp = bridge.http_fetch(req).await?;
            Ok(serde_json::to_value(resp).unwrap_or(JsonValue::Null))
        }
        "time.toLocal" => handle_time_to_local(&payload, default_timezone),
        "time.toUtc" => handle_time_to_utc(&payload, default_timezone),
        "log" => {
            if let Some(msg) = payload["message"].as_str() {
                tracing::debug!(plugin_id = %manifest.id, "plugin log: {msg}");
            }
            Ok(JsonValue::Null)
        }
        other => Err(CoreError::PluginRuntime(format!(
            "unknown host bridge operation '{other}'"
        ))),
    }
}

fn ensure_store(manifest: &PluginManifest) -> Result<()> {
    if !manifest.requires.store {
        return Err(CoreError::CapabilityMissing(
            "plugin must declare `requires.store = true` to use ctx.store".into(),
        ));
    }
    Ok(())
}

fn ensure_scheduler(manifest: &PluginManifest) -> Result<()> {
    if !manifest.requires.scheduler {
        return Err(CoreError::CapabilityMissing(
            "plugin must declare `requires.scheduler = true` to use ctx.schedule".into(),
        ));
    }
    Ok(())
}

fn parse_requested_tz(tz_opt: Option<&str>, default_timezone: &str) -> Result<Tz> {
    match tz_opt {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CoreError::PluginRuntime(
                    "invalid timezone '': expected an IANA timezone name (e.g. 'Asia/Jakarta', 'UTC')"
                        .into(),
                ));
            }
            trimmed
                .parse::<Tz>()
                .map_err(|_| CoreError::PluginRuntime(format!("invalid IANA timezone '{trimmed}'")))
        }
        None => Ok(crate::scheduler::resolve_timezone(default_timezone)),
    }
}

fn parse_wall_clock_datetime(raw: &str) -> Result<NaiveDateTime> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    let format_ok = match bytes.len() {
        16 => {
            bytes[4] == b'-'
                && bytes[7] == b'-'
                && bytes[10] == b'T'
                && bytes[13] == b':'
                && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15]
                    .into_iter()
                    .all(|i| bytes[i].is_ascii_digit())
        }
        19 => {
            bytes[4] == b'-'
                && bytes[7] == b'-'
                && bytes[10] == b'T'
                && bytes[13] == b':'
                && bytes[16] == b':'
                && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
                    .into_iter()
                    .all(|i| bytes[i].is_ascii_digit())
        }
        _ => false,
    };
    if !format_ok {
        return Err(CoreError::PluginRuntime(format!(
            "invalid local datetime '{raw}': expected YYYY-MM-DDTHH:MM or YYYY-MM-DDTHH:MM:SS"
        )));
    }
    let fmt = if bytes.len() == 16 {
        "%Y-%m-%dT%H:%M"
    } else {
        "%Y-%m-%dT%H:%M:%S"
    };
    NaiveDateTime::parse_from_str(s, fmt).map_err(|e| {
        CoreError::PluginRuntime(format!(
            "invalid local datetime '{raw}': expected YYYY-MM-DDTHH:MM or YYYY-MM-DDTHH:MM:SS ({e})"
        ))
    })
}

fn handle_time_to_local(payload: &JsonValue, default_timezone: &str) -> Result<JsonValue> {
    let iso_opt = match payload.get("isoTimestamp") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(CoreError::PluginRuntime(
                "time.toLocal `isoTimestamp` must be an RFC3339 string".into(),
            ));
        }
    };
    let tz_opt = match payload.get("timezone") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(CoreError::PluginRuntime(
                "time.toLocal `timezone` must be an IANA timezone string".into(),
            ));
        }
    };

    let utc_dt = match iso_opt {
        Some(raw) => DateTime::parse_from_rfc3339(raw.trim())
            .map_err(|e| {
                CoreError::PluginRuntime(format!("invalid RFC3339 timestamp '{raw}': {e}"))
            })?
            .with_timezone(&Utc),
        None => Utc::now(),
    };
    let tz = parse_requested_tz(tz_opt, default_timezone)?;
    let local = utc_dt.with_timezone(&tz);
    let offset_minutes = local.offset().fix().local_minus_utc() / 60;

    Ok(json!({
        "year": local.year(),
        "month": local.month(),
        "day": local.day(),
        "hour": local.hour(),
        "minute": local.minute(),
        "second": local.second(),
        "weekday": local.weekday().num_days_from_sunday(),
        "offsetMinutes": offset_minutes,
        "timezone": tz.name(),
        "iso": local.to_rfc3339(),
    }))
}

fn handle_time_to_utc(payload: &JsonValue, default_timezone: &str) -> Result<JsonValue> {
    let raw = payload
        .get("localDateTime")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            CoreError::PluginRuntime(
                "time.toUtc requires `localDateTime` string (YYYY-MM-DDTHH:MM or YYYY-MM-DDTHH:MM:SS)"
                    .into(),
            )
        })?;
    let tz_opt = match payload.get("timezone") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(CoreError::PluginRuntime(
                "time.toUtc `timezone` must be an IANA timezone string".into(),
            ));
        }
    };

    let naive = parse_wall_clock_datetime(raw)?;
    let tz = parse_requested_tz(tz_opt, default_timezone)?;
    let resolved = match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt,
        LocalResult::Ambiguous(earliest, _latest) => earliest,
        LocalResult::None => {
            return Err(CoreError::PluginRuntime(format!(
                "local datetime '{raw}' does not exist in timezone '{}' (DST spring-forward gap)",
                tz.name()
            )));
        }
    };
    Ok(json!(
        resolved
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    ))
}

const CTX_BUILDER_JS: &str = r#"(function(hostCall, metaJson, capsJson) {
  const meta = JSON.parse(metaJson);
  const caps = JSON.parse(capsJson);

  function invoke(op, payload) {
    const raw = hostCall(op, JSON.stringify(payload ?? {}));
    const res = JSON.parse(raw);
    if (!res.ok) {
      throw new Error(res.error || ("host call failed: " + op));
    }
    return res.value;
  }

  const configMap = Object.freeze(Object.assign({}, meta.config || {}));

  const ctx = {
    pluginId: meta.plugin_id,
    roomId: meta.room_id,
    roomKind: meta.room_kind,
    prefix: meta.prefix,
    timezone: meta.timezone,
    utcOffsetMinutes: meta.utc_offset_minutes,
    sender: meta.sender ? Object.freeze(Object.assign({}, meta.sender)) : null,
    message: meta.message ? Object.freeze(Object.assign({}, meta.message)) : null,
    config: Object.freeze({
      get(key) {
        return Object.prototype.hasOwnProperty.call(configMap, key) ? configMap[key] : undefined;
      },
      all() {
        return Object.assign({}, configMap);
      },
    }),
    time: Object.freeze({
      toLocal(isoTimestamp, timezone) {
        return Object.freeze(invoke("time.toLocal", {
          isoTimestamp: isoTimestamp == null ? null : String(isoTimestamp),
          timezone: timezone == null ? null : String(timezone),
        }));
      },
      toUtc(localDateTime, timezone) {
        return invoke("time.toUtc", {
          localDateTime: localDateTime == null ? null : String(localDateTime),
          timezone: timezone == null ? null : String(timezone),
        });
      },
    }),
    log(message) {
      invoke("log", { message: String(message) });
    },
  };

  if (caps.sendText) {
    ctx.reply = function(text, opts) {
      return invoke("reply", { text: String(text), opts: opts || null });
    };
  }
  if (caps.sendText && caps.reply) {
    ctx.replyAndBind = function(text, opts) {
      return invoke("replyAndBind", { text: String(text), opts: opts || {} });
    };
  }
  if (caps.reactions) {
    ctx.react = function(messageId, emoji) {
      return invoke("react", { messageId: String(messageId), emoji: String(emoji) });
    };
  }
  if (caps.deleteMessage) {
    ctx.deleteMessage = function(messageId) {
      return invoke("deleteMessage", { messageId: String(messageId) });
    };
  }
  if (caps.polls) {
    ctx.sendPoll = function(question, options, allowMultiple) {
      return invoke("sendPoll", {
        question: String(question),
        options: Array.isArray(options) ? options.map(String) : [],
        allowMultiple: Boolean(allowMultiple),
      });
    };
  }
  if (caps.dmInitiate) {
    ctx.sendDm = function(userId, text) {
      return invoke("sendDm", { userId: String(userId), text: String(text) });
    };
  }
  if (caps.store) {
    ctx.store = Object.freeze({
      get(key) {
        return invoke("store.get", { key: String(key) });
      },
      set(key, value, ttlSeconds) {
        return invoke("store.set", {
          key: String(key),
          value: value === undefined ? null : value,
          ttlSeconds: typeof ttlSeconds === "number" ? ttlSeconds : null,
        });
      },
      delete(key) {
        return invoke("store.delete", { key: String(key) });
      },
      listKeys(prefix) {
        return invoke("store.listKeys", { prefix: prefix == null ? null : String(prefix) });
      },
    });
  }
  if (caps.scheduler) {
    ctx.schedule = Object.freeze({
      after(delaySeconds, name, payload, opts) {
        return invoke("schedule.after", {
          delaySeconds: Number(delaySeconds),
          name: String(name),
          payload: payload === undefined ? null : payload,
          maxDelaySeconds: opts && typeof opts.maxDelaySeconds === "number" ? opts.maxDelaySeconds : null,
        });
      },
      at(isoTimestamp, name, payload, opts) {
        return invoke("schedule.at", {
          isoTimestamp: String(isoTimestamp),
          name: String(name),
          payload: payload === undefined ? null : payload,
          maxDelaySeconds: opts && typeof opts.maxDelaySeconds === "number" ? opts.maxDelaySeconds : null,
        });
      },
      cron(expr, name, payload) {
        return invoke("schedule.cron", {
          expr: String(expr),
          name: String(name),
          payload: payload === undefined ? null : payload,
        });
      },
      cancel(jobId) {
        return invoke("schedule.cancel", { jobId: String(jobId) });
      },
      list() {
        return invoke("schedule.list", {});
      },
    });
  }
  if (caps.http) {
    function wrapResp(resp) {
      return Object.freeze({
        status: resp.status,
        headers: Object.freeze(Object.assign({}, resp.headers || {})),
        body: resp.body,
        json() {
          return JSON.parse(resp.body);
        },
      });
    }
    ctx.http = Object.freeze({
      fetch(url, opts) {
        const o = opts || {};
        return wrapResp(invoke("http.fetch", {
          method: o.method ? String(o.method) : "GET",
          url: String(url),
          headers: o.headers || {},
          body: o.body == null ? null : String(o.body),
        }));
      },
      get(url, headers) {
        return wrapResp(invoke("http.fetch", {
          method: "GET",
          url: String(url),
          headers: headers || {},
          body: null,
        }));
      },
      post(url, body, headers) {
        return wrapResp(invoke("http.fetch", {
          method: "POST",
          url: String(url),
          headers: headers || {},
          body: typeof body === "string" ? body : JSON.stringify(body),
        }));
      },
    });
  }

  return Object.freeze(ctx);
})"#;

#[cfg(test)]
mod tests {
    use semver::Version;
    use std::sync::Mutex;

    use crate::types::{CommandSpec, PluginRequires, RoomScope};

    use super::*;

    #[derive(Default)]
    struct MockBridge {
        replies: Mutex<Vec<String>>,
        kv: Mutex<HashMap<String, JsonValue>>,
        http_delay_ms: u64,
    }

    #[async_trait]
    impl PluginHostBridge for MockBridge {
        async fn reply(&self, text: String, _opts: ReplyOptions) -> Result<Option<String>> {
            let mut r = self.replies.lock().unwrap();
            r.push(text);
            Ok(Some(format!("msg-{}", r.len())))
        }
        async fn reply_and_bind(
            &self,
            text: String,
            _opts: BindSessionOptions,
        ) -> Result<Option<String>> {
            self.reply(text, ReplyOptions::default()).await
        }
        async fn react(&self, _message_id: String, _emoji: String) -> Result<()> {
            Ok(())
        }
        async fn delete_message(&self, _message_id: String) -> Result<()> {
            Ok(())
        }
        async fn send_poll(
            &self,
            _question: String,
            _options: Vec<String>,
            _allow_multiple: bool,
        ) -> Result<Option<String>> {
            Ok(Some("poll-1".into()))
        }
        async fn send_dm(&self, _user_id: String, _text: String) -> Result<()> {
            Ok(())
        }
        async fn store_get(&self, key: String) -> Result<Option<JsonValue>> {
            Ok(self.kv.lock().unwrap().get(&key).cloned())
        }
        async fn store_set(
            &self,
            key: String,
            value: JsonValue,
            _ttl_seconds: Option<u64>,
        ) -> Result<()> {
            self.kv.lock().unwrap().insert(key, value);
            Ok(())
        }
        async fn store_delete(&self, key: String) -> Result<()> {
            self.kv.lock().unwrap().remove(&key);
            Ok(())
        }
        async fn store_list_keys(&self, _prefix: Option<String>) -> Result<Vec<String>> {
            Ok(self.kv.lock().unwrap().keys().cloned().collect())
        }
        async fn schedule_after(
            &self,
            _delay_seconds: u64,
            _name: String,
            _payload: JsonValue,
            _max_delay_seconds: Option<u64>,
        ) -> Result<String> {
            Ok("job-1".into())
        }
        async fn schedule_at(
            &self,
            _iso_timestamp: String,
            _name: String,
            _payload: JsonValue,
            _max_delay_seconds: Option<u64>,
        ) -> Result<String> {
            Ok("job-2".into())
        }
        async fn schedule_cron(
            &self,
            _expr: String,
            _name: String,
            _payload: JsonValue,
        ) -> Result<String> {
            Ok("job-3".into())
        }
        async fn schedule_cancel(&self, _job_id: String) -> Result<bool> {
            Ok(true)
        }
        async fn schedule_list(&self) -> Result<Vec<JsonValue>> {
            Ok(vec![])
        }
        async fn http_fetch(&self, _req: HttpRequest) -> Result<HttpResponse> {
            if self.http_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.http_delay_ms)).await;
            }
            Ok(HttpResponse {
                status: 200,
                headers: HashMap::new(),
                body: "{\"ok\":true}".into(),
            })
        }
    }

    fn make_plugin(id: &str, requires: PluginRequires, source_js: &str) -> LoadedPlugin {
        LoadedPlugin {
            manifest: PluginManifest {
                id: id.into(),
                name: id.into(),
                version: Version::new(1, 0, 0),
                description: String::new(),
                entry: "index.js".into(),
                room_scope: RoomScope::Any,
                commands: vec![CommandSpec {
                    name: "run".into(),
                    description: String::new(),
                    usage: None,
                    admin_only: false,
                }],
                config: vec![],
                requires,
            },
            source_js: source_js.into(),
            verified: true,
            pinned_sha: None,
        }
    }

    fn make_ctx(plugin_id: &str, room_id: &str) -> InvocationContext {
        InvocationContext {
            plugin_id: plugin_id.into(),
            room_id: room_id.into(),
            room_kind: RoomKind::Group,
            prefix: "!".into(),
            timezone: crate::types::DEFAULT_ROOM_TIMEZONE.into(),
            utc_offset_minutes: 0,
            sender: Some(SenderMeta {
                id: "u1".into(),
                name: "Alice".into(),
                role: Role::Member,
                is_admin: false,
            }),
            message: None,
            config: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn infinite_loop_is_killed_by_cpu_interrupt_timeout() {
        let rt = PluginRuntime::new();
        let plugin = make_plugin(
            "spin",
            PluginRequires::default(),
            "export default { commands: { run() { while (true) {} } } };",
        );
        let bridge = Arc::new(MockBridge::default());
        let limits = SandboxLimits {
            timeout_ms: 80,
            max_wall_clock_ms: 500,
            ..SandboxLimits::default()
        };

        let start = Instant::now();
        let res = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("spin", "r1"),
                limits,
                bridge,
            )
            .await;

        assert!(matches!(res, Err(CoreError::PluginTimeout(80))));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn http_loop_hits_request_cap_and_wall_clock_ceiling() {
        let rt = PluginRuntime::new();
        let plugin = make_plugin(
            "httploop",
            PluginRequires {
                http: vec!["api.example.com".into()],
                ..PluginRequires::default()
            },
            r#"export default {
                commands: {
                    run(ctx) {
                        for (let i = 0; i < 20; i++) {
                            ctx.http.get("https://api.example.com/slow");
                        }
                    }
                }
            };"#,
        );
        let bridge = Arc::new(MockBridge {
            http_delay_ms: 150,
            ..MockBridge::default()
        });
        let limits = SandboxLimits {
            timeout_ms: 200,
            http_timeout_ms: 500,
            max_wall_clock_ms: 250,
            max_http_requests: 10,
            ..SandboxLimits::default()
        };
        let res = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("httploop", "r1"),
                limits,
                bridge,
            )
            .await;
        assert!(matches!(res, Err(CoreError::PluginTimeout(_))));

        let fast_bridge = Arc::new(MockBridge::default());
        let cap_limits = SandboxLimits {
            max_http_requests: 2,
            ..SandboxLimits::default()
        };
        let cap_res = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("httploop", "r1"),
                cap_limits,
                fast_bridge,
            )
            .await;
        assert!(
            cap_res
                .unwrap_err()
                .to_string()
                .contains("per-invocation HTTP request cap")
        );
    }

    #[tokio::test]
    async fn outbound_action_cap_blocks_spam_amplification() {
        let rt = PluginRuntime::new();
        let plugin = make_plugin(
            "spammer",
            PluginRequires {
                platform: vec![PlatformCapability::SendText],
                ..PluginRequires::default()
            },
            r#"export default {
                commands: {
                    run(ctx) {
                        for (let i = 0; i < 10; i++) {
                            ctx.reply("spam " + i);
                        }
                    }
                }
            };"#,
        );
        let bridge = Arc::new(MockBridge::default());
        let limits = SandboxLimits {
            max_outbound_actions: 3,
            ..SandboxLimits::default()
        };
        let res = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("spammer", "r1"),
                limits,
                bridge.clone(),
            )
            .await;
        assert!(res.is_err());
        assert_eq!(bridge.replies.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn memory_cap_prevents_heap_exhaustion() {
        let rt = PluginRuntime::new();
        let plugin = make_plugin(
            "oom",
            PluginRequires::default(),
            r#"export default {
                commands: {
                    run() {
                        const chunks = [];
                        for (let i = 0; i < 10000; i++) {
                            chunks.push("x".repeat(65536));
                        }
                        return chunks.length;
                    }
                }
            };"#,
        );
        let bridge = Arc::new(MockBridge::default());
        let limits = SandboxLimits {
            memory_bytes: 2 * 1024 * 1024,
            timeout_ms: 2_000,
            ..SandboxLimits::default()
        };

        let res = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("oom", "r1"),
                limits,
                bridge,
            )
            .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn zero_cross_room_js_heap_leakage() {
        let rt = PluginRuntime::new();
        let plugin = make_plugin(
            "leaktest",
            PluginRequires::default(),
            r#"
            let moduleGlobal = [];
            export default {
                commands: {
                    run(ctx, args) {
                        if (args) {
                            moduleGlobal.push(args);
                            globalThis.leaked = args;
                        }
                        return { moduleGlobal, leaked: globalThis.leaked ?? null };
                    }
                }
            };"#,
        );
        let bridge = Arc::new(MockBridge::default());

        let r1 = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: "room1-secret".into(),
                    argv: vec!["room1-secret".into()],
                },
                make_ctx("leaktest", "room-1"),
                SandboxLimits::default(),
                bridge.clone(),
            )
            .await
            .unwrap();
        assert_eq!(r1["leaked"], json!("room1-secret"));

        let r2 = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("leaktest", "room-2"),
                SandboxLimits::default(),
                bridge,
            )
            .await
            .unwrap();
        assert_eq!(r2["moduleGlobal"], json!([]));
        assert_eq!(r2["leaked"], JsonValue::Null);
    }

    #[tokio::test]
    async fn capability_gating_enforces_send_text_reply_mentions_and_session_id() {
        let rt = PluginRuntime::new();
        let minimal = make_plugin(
            "minimal",
            PluginRequires::default(),
            r#"export default {
                commands: {
                    run(ctx) {
                        return {
                            hasStore: typeof ctx.store !== "undefined",
                            hasSchedule: typeof ctx.schedule !== "undefined",
                            hasHttp: typeof ctx.http !== "undefined",
                            hasReact: typeof ctx.react !== "undefined",
                            hasReply: typeof ctx.reply !== "undefined",
                            hasReplyAndBind: typeof ctx.replyAndBind !== "undefined",
                            hasHostLeak: typeof globalThis.__malabar_host_call !== "undefined",
                        };
                    }
                }
            };"#,
        );
        let bridge = Arc::new(MockBridge::default());
        let out = rt
            .execute(
                &minimal,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("minimal", "r1"),
                SandboxLimits::default(),
                bridge.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            json!({
                "hasStore": false,
                "hasSchedule": false,
                "hasHttp": false,
                "hasReact": false,
                "hasReply": false,
                "hasReplyAndBind": false,
                "hasHostLeak": false,
            })
        );

        let text_only = make_plugin(
            "textonly",
            PluginRequires {
                platform: vec![PlatformCapability::SendText],
                ..PluginRequires::default()
            },
            r#"export default {
                commands: {
                    run(ctx) {
                        ctx.reply("hi", { mentions: ["u2"] });
                    }
                }
            };"#,
        );
        let mention_err = rt
            .execute(
                &text_only,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("textonly", "r1"),
                SandboxLimits::default(),
                bridge.clone(),
            )
            .await;
        assert!(mention_err.unwrap_err().to_string().contains("mentions"));

        let bad_bind = make_plugin(
            "badbind",
            PluginRequires {
                platform: vec![PlatformCapability::SendText, PlatformCapability::Reply],
                ..PluginRequires::default()
            },
            r#"export default {
                commands: {
                    run(ctx) {
                        ctx.replyAndBind("prompt", { sessionId: "   " });
                    }
                }
            };"#,
        );
        assert!(
            rt.execute(
                &bad_bind,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("badbind", "r1"),
                SandboxLimits::default(),
                bridge.clone(),
            )
            .await
            .is_err()
        );

        let full = make_plugin(
            "full",
            PluginRequires {
                store: true,
                scheduler: true,
                http: vec!["api.example.com".into()],
                platform: vec![
                    PlatformCapability::SendText,
                    PlatformCapability::Reply,
                    PlatformCapability::Reactions,
                ],
                hooks: vec![],
            },
            r#"export default {
                commands: {
                    async run(ctx) {
                        ctx.store.set("k", { count: 7 });
                        const val = ctx.store.get("k");
                        const jobId = ctx.schedule.after(60, "tick", { n: 1 });
                        const res = ctx.http.get("https://api.example.com/ok");
                        ctx.reply("done " + val.count);
                        return { val, jobId, status: res.status, bodyJson: res.json() };
                    }
                }
            };"#,
        );
        let out_full = rt
            .execute(
                &full,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                make_ctx("full", "r1"),
                SandboxLimits::default(),
                bridge.clone(),
            )
            .await
            .unwrap();
        assert_eq!(out_full["val"]["count"], json!(7));
        assert_eq!(out_full["jobId"], json!("job-1"));
        assert_eq!(out_full["status"], json!(200));
        assert_eq!(out_full["bodyJson"]["ok"], json!(true));
        assert_eq!(bridge.replies.lock().unwrap().as_slice(), &["done 7"]);
    }

    #[tokio::test]
    async fn ctx_exposes_timezone_offset_and_dst_aware_time_helpers() {
        let rt = PluginRuntime::new();
        let plugin = make_plugin(
            "tztest",
            PluginRequires::default(),
            r#"export default {
                commands: {
                    run(ctx) {
                        const nowLocal = ctx.time.toLocal();
                        const jkt = ctx.time.toLocal("2026-07-15T12:30:45Z");
                        const nySummer = ctx.time.toLocal("2026-07-15T12:30:00Z", "America/New_York");
                        const nyWinter = ctx.time.toLocal("2026-01-15T12:30:00Z", "America/New_York");
                        const jktUtcShort = ctx.time.toUtc("2026-07-15T19:30");
                        const jktUtcSecs = ctx.time.toUtc("2026-07-15T19:30:45");
                        const nyEdtUtc = ctx.time.toUtc("2026-07-15T08:30", "America/New_York");
                        const nyEstUtc = ctx.time.toUtc("2026-01-15T07:30", "America/New_York");
                        // DST fall-back ambiguous 2026-11-01 01:30 in America/New_York -> earliest occurrence (EDT, UTC-4 -> 05:30Z)
                        const nyFallBack = ctx.time.toUtc("2026-11-01T01:30", "America/New_York");

                        // DST spring-forward nonexistent 2026-03-08 02:30 in America/New_York -> explicit error
                        let gapError = null;
                        try {
                            ctx.time.toUtc("2026-03-08T02:30", "America/New_York");
                        } catch (e) {
                            gapError = e.message;
                        }

                        // Invalid timezone -> explicit error
                        let badTzError = null;
                        try {
                            ctx.time.toLocal("2026-07-15T12:00:00Z", "Mars/Olympus");
                        } catch (e) {
                            badTzError = e.message;
                        }

                        // Invalid wall-clock format (trailing Z) -> explicit error
                        let badFormatError = null;
                        try {
                            ctx.time.toUtc("2026-07-15T19:30:00Z");
                        } catch (e) {
                            badFormatError = e.message;
                        }

                        return {
                            timezone: ctx.timezone,
                            utcOffsetMinutes: ctx.utcOffsetMinutes,
                            nowTimezone: nowLocal.timezone,
                            nowOffset: nowLocal.offsetMinutes,
                            jkt,
                            nySummer,
                            nyWinter,
                            jktUtcShort,
                            jktUtcSecs,
                            nyEdtUtc,
                            nyEstUtc,
                            nyFallBack,
                            gapError,
                            badTzError,
                            badFormatError,
                        };
                    }
                }
            };"#,
        );

        let mut inv_ctx = make_ctx("tztest", "r1");
        inv_ctx.timezone = "Asia/Jakarta".into();
        inv_ctx.utc_offset_minutes = 420;

        let bridge = Arc::new(MockBridge::default());
        let out = rt
            .execute(
                &plugin,
                PluginInvocation::Command {
                    name: "run".into(),
                    args: String::new(),
                    argv: vec![],
                },
                inv_ctx,
                SandboxLimits::default(),
                bridge,
            )
            .await
            .unwrap();

        assert_eq!(out["timezone"], json!("Asia/Jakarta"));
        assert_eq!(out["utcOffsetMinutes"], json!(420));
        assert_eq!(out["nowTimezone"], json!("Asia/Jakarta"));
        assert_eq!(out["nowOffset"], json!(420));

        assert_eq!(
            out["jkt"],
            json!({
                "year": 2026,
                "month": 7,
                "day": 15,
                "hour": 19,
                "minute": 30,
                "second": 45,
                "weekday": 3,
                "offsetMinutes": 420,
                "timezone": "Asia/Jakarta",
                "iso": "2026-07-15T19:30:45+07:00"
            })
        );
        assert_eq!(out["nySummer"]["hour"], json!(8));
        assert_eq!(out["nySummer"]["offsetMinutes"], json!(-240));
        assert_eq!(out["nySummer"]["iso"], json!("2026-07-15T08:30:00-04:00"));
        assert_eq!(out["nyWinter"]["hour"], json!(7));
        assert_eq!(out["nyWinter"]["offsetMinutes"], json!(-300));
        assert_eq!(out["nyWinter"]["iso"], json!("2026-01-15T07:30:00-05:00"));

        assert_eq!(out["jktUtcShort"], json!("2026-07-15T12:30:00Z"));
        assert_eq!(out["jktUtcSecs"], json!("2026-07-15T12:30:45Z"));
        assert_eq!(out["nyEdtUtc"], json!("2026-07-15T12:30:00Z"));
        assert_eq!(out["nyEstUtc"], json!("2026-01-15T12:30:00Z"));
        assert_eq!(out["nyFallBack"], json!("2026-11-01T05:30:00Z"));

        assert!(
            out["gapError"]
                .as_str()
                .unwrap()
                .contains("DST spring-forward gap")
        );
        assert!(
            out["badTzError"]
                .as_str()
                .unwrap()
                .contains("invalid IANA timezone")
        );
        assert!(
            out["badFormatError"]
                .as_str()
                .unwrap()
                .contains("invalid local datetime")
        );
    }
}
