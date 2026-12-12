use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rquickjs::{Context, Ctx, Function, Module, Object, Promise, Runtime, Value, WriteOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

use crate::http_guard::{HttpRequest, HttpResponse};
use crate::types::{
    LoadedPlugin, OutboundMedia, PlatformCapability, PluginManifest, Role, RoomKind, SandboxLimits,
};
use crate::{CoreError, Result};

/// Request/response options for `ctx.reply(text, opts)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplyOptions {
    #[serde(default, rename = "replyTo")]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default)]
    pub media: Option<OutboundMedia>,
}

/// Options for `ctx.replyAndBind(text, sessionOpts)`.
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

/// Host-side callbacks invoked by a sandboxed JS plugin during a single execution.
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

/// Read-only invocation metadata passed into JS `ctx`.
#[derive(Debug, Clone, Serialize)]
pub struct InvocationContext {
    pub plugin_id: String,
    pub room_id: String,
    pub room_kind: RoomKind,
    pub prefix: String,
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

/// Which handler on the plugin's default export to invoke.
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

type BytecodeKey = (String, [u8; 32]);
type BytecodeCache = HashMap<BytecodeKey, Arc<Vec<u8>>>;

/// QuickJS runtime manager with compiled bytecode caching and per-invocation fresh contexts.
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

    /// Clear cached compiled bytecode (e.g. after `!host reload`).
    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.bytecode_cache.write() {
            guard.clear();
        }
    }

    /// Compile JS plugin source into QuickJS module bytecode once and cache by `(plugin_id, sha256)`.
    pub fn get_or_compile(&self, plugin: &LoadedPlugin) -> Result<Arc<Vec<u8>>> {
        let mut hasher = Sha256::new();
        hasher.update(plugin.source_js.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        let cache_key = (plugin.manifest.id.clone(), hash);

        if let Ok(guard) = self.bytecode_cache.read()
            && let Some(cached) = guard.get(&cache_key)
        {
            return Ok(Arc::clone(cached));
        }

        let bytecode = compile_module_bytecode(&plugin.manifest.id, &plugin.source_js)?;
        let arc_bytes = Arc::new(bytecode);
        if let Ok(mut guard) = self.bytecode_cache.write() {
            guard.insert(cache_key, Arc::clone(&arc_bytes));
        }
        Ok(arc_bytes)
    }

    /// Execute a plugin invocation inside a brand-new QuickJS Runtime & Context loaded from
    /// cached bytecode, enforcing RAM, CPU timeout, and capability isolation.
    pub async fn execute(
        &self,
        plugin: &LoadedPlugin,
        invocation: PluginInvocation,
        inv_ctx: InvocationContext,
        limits: SandboxLimits,
        bridge: Arc<dyn PluginHostBridge>,
    ) -> Result<JsonValue> {
        let bytecode = self.get_or_compile(plugin)?;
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

fn compile_module_bytecode(plugin_id: &str, source_js: &str) -> Result<Vec<u8>> {
    let rt = Runtime::new()
        .map_err(|e| CoreError::PluginRuntime(format!("init quickjs compiler: {e}")))?;
    rt.set_memory_limit(16 * 1024 * 1024);
    let ctx = Context::full(&rt)
        .map_err(|e| CoreError::PluginRuntime(format!("init compiler context: {e}")))?;
    ctx.with(|ctx| {
        let module = Module::declare(ctx.clone(), format!("{plugin_id}.js"), source_js)
            .map_err(|e| format_js_error(&ctx, e, "compile error"))?;
        module
            .write(WriteOptions::default())
            .map_err(|e| format_js_error(&ctx, e, "bytecode write error"))
    })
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
    rt.set_max_stack_size(512 * 1024);

    let deadline = Arc::new(Mutex::new(
        Instant::now() + Duration::from_millis(limits.timeout_ms),
    ));
    let timed_out = Arc::new(AtomicBool::new(false));

    let deadline_for_irq = Arc::clone(&deadline);
    let timed_out_for_irq = Arc::clone(&timed_out);
    rt.set_interrupt_handler(Some(Box::new(move || {
        let expired = deadline_for_irq
            .lock()
            .map(|d| Instant::now() >= *d)
            .unwrap_or(true);
        if expired {
            timed_out_for_irq.store(true, Ordering::SeqCst);
        }
        expired
    })));

    let ctx = Context::full(&rt)
        .map_err(|e| CoreError::PluginRuntime(format!("init quickjs context: {e}")))?;

    let manifest_for_host = manifest.clone();
    let deadline_for_host = Arc::clone(&deadline);
    let max_http_ms = limits.http_timeout_ms;

    let result = ctx.with(|ctx| -> Result<JsonValue> {
        // 1. Build the host-call bridge closure (not placed on globalThis).
        let host_call = Function::new(
            ctx.clone(),
            move |op: String, payload_json: String| -> rquickjs::Result<String> {
                let payload: JsonValue = serde_json::from_str(&payload_json).unwrap_or(JsonValue::Null);
                let io_start = Instant::now();
                let res = tokio_handle.block_on(dispatch_host_op(
                    &manifest_for_host,
                    bridge.as_ref(),
                    &op,
                    payload,
                ));
                // Give external HTTP I/O wait time back to the JS CPU budget (up to http_timeout_ms).
                if op == "http.fetch"
                    && let Ok(mut d) = deadline_for_host.lock()
                {
                    let wait = io_start.elapsed().min(Duration::from_millis(max_http_ms));
                    *d += wait;
                }
                let envelope = match res {
                    Ok(val) => json!({ "ok": true, "value": val }),
                    Err(err) => json!({ "ok": false, "error": err.to_string() }),
                };
                Ok(envelope.to_string())
            },
        )
        .map_err(|e| format_js_error(&ctx, e, "bridge setup error"))?;

        // 2. Construct the capability-scoped `ctx` JS object.
        let capabilities = json!({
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

        // 3. Load cached bytecode module into this fresh context.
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

        // 4. Invoke the requested handler.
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

        // 5. If the handler returned a Promise (e.g. `async`), drain jobs and await its result.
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
        return Err(CoreError::PluginTimeout(limits.timeout_ms));
    }
    result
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

/// Rust-side capability enforcement for every host bridge operation (defense in depth).
async fn dispatch_host_op(
    manifest: &PluginManifest,
    bridge: &dyn PluginHostBridge,
    op: &str,
    payload: JsonValue,
) -> Result<JsonValue> {
    match op {
        "reply" => {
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
            if opts.media.is_some()
                && !manifest
                    .requires
                    .platform
                    .contains(&PlatformCapability::MediaSend)
            {
                return Err(CoreError::CapabilityMissing(
                    "plugin must declare `media_send` in requires.platform to send media".into(),
                ));
            }
            let msg_id = bridge.reply(text, opts).await?;
            Ok(json!(msg_id))
        }
        "replyAndBind" => {
            let text = payload["text"]
                .as_str()
                .ok_or_else(|| {
                    CoreError::PluginRuntime("replyAndBind requires string `text`".into())
                })?
                .to_string();
            let opts: BindSessionOptions = serde_json::from_value(payload["opts"].clone())
                .map_err(|e| CoreError::PluginRuntime(format!("invalid bind options: {e}")))?;
            let session_id = opts.session_id.clone();
            let msg_id = bridge.reply_and_bind(text, opts).await?;
            Ok(json!({ "messageId": msg_id, "sessionId": session_id }))
        }
        "react" => {
            if !manifest
                .requires
                .platform
                .contains(&PlatformCapability::Reactions)
            {
                return Err(CoreError::CapabilityMissing(
                    "plugin must declare `reactions` in requires.platform".into(),
                ));
            }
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
            if !manifest
                .requires
                .platform
                .contains(&PlatformCapability::DeleteMessage)
            {
                return Err(CoreError::CapabilityMissing(
                    "plugin must declare `delete_message` in requires.platform".into(),
                ));
            }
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
            if !manifest
                .requires
                .platform
                .contains(&PlatformCapability::Polls)
            {
                return Err(CoreError::CapabilityMissing(
                    "plugin must declare `polls` in requires.platform".into(),
                ));
            }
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
            if !manifest
                .requires
                .platform
                .contains(&PlatformCapability::DmInitiate)
            {
                return Err(CoreError::CapabilityMissing(
                    "plugin must declare `dm_initiate` in requires.platform".into(),
                ));
            }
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

/// JS bootstrap that creates a clean, capability-scoped `ctx` object without leaking
/// the raw host bridge onto `globalThis`.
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
    log(message) {
      invoke("log", { message: String(message) });
    },
    reply(text, opts) {
      return invoke("reply", { text: String(text), opts: opts || null });
    },
    replyAndBind(text, opts) {
      return invoke("replyAndBind", { text: String(text), opts: opts || {} });
    },
  };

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
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "timeout kill took too long: {:?}",
            start.elapsed()
        );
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
        assert!(
            res.is_err(),
            "expected OOM allocation to fail inside 2MB sandbox"
        );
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

        // Room 1 mutates module-scope variable & globalThis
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

        // Room 2 gets a fresh context from cached bytecode — sees ZERO state from Room 1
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
    async fn capability_gating_only_exposes_declared_apis() {
        let rt = PluginRuntime::new();
        // Minimal plugin with no store, scheduler, http, or reactions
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
                            hasReply: typeof ctx.reply === "function",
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
                "hasReply": true,
                "hasHostLeak": false,
            })
        );

        // Plugin with store + scheduler + http gets those APIs and can call them
        let full = make_plugin(
            "full",
            PluginRequires {
                store: true,
                scheduler: true,
                http: vec!["api.example.com".into()],
                platform: vec![PlatformCapability::Reactions],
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
}
