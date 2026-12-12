use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::control_plane::{handle_control_command, is_builtin_command};
use crate::http_guard::{HttpGuard, HttpRequest, HttpResponse};
use crate::ports::{PersistenceAdapter, PlatformAdapter, PolicyAdapter, RegistryAdapter};
use crate::runtime::{
    BindSessionOptions, InvocationContext, PluginHostBridge, PluginInvocation, PluginRuntime,
    ReplyOptions, SenderMeta,
};
use crate::scheduler::{RecoveryDisposition, classify_missed_job, parse_cron_next};
use crate::secrets::SecretBox;
use crate::types::{
    AuditEntry, HookKind, IncomingMessage, JobSchedule, LoadedPlugin, PlatformAction, ReplySession,
    Role, RoomEvent, RoomEventKind, RoomKey, RoomKind, RoomPluginState, ScheduledJob, Sender,
};
use crate::{CoreError, Result};

const CIRCUIT_BREAKER_THRESHOLD: usize = 5;
const CIRCUIT_BREAKER_WINDOW_SECS: i64 = 300; // 5 minutes

#[derive(Debug, Default)]
struct CircuitState {
    failures: Vec<DateTime<Utc>>,
}

/// Configuration for constructing a `MalabarEngine`.
#[derive(Clone, Default)]
pub struct EngineConfig {
    pub host_admins: HashSet<String>,
    pub secrets: Option<SecretBox>,
}

/// Core hexagonal orchestration engine for Malabar.
pub struct MalabarEngine {
    persistence: Arc<dyn PersistenceAdapter>,
    registry: Arc<dyn RegistryAdapter>,
    policy: Arc<dyn PolicyAdapter>,
    adapters: RwLock<HashMap<String, Arc<dyn PlatformAdapter>>>,
    runtime: Arc<PluginRuntime>,
    http_guard: HttpGuard,
    secrets: SecretBox,
    host_admins: HashSet<String>,
    circuits: RwLock<HashMap<(String, String), CircuitState>>,
}

impl MalabarEngine {
    pub fn new(
        persistence: Arc<dyn PersistenceAdapter>,
        registry: Arc<dyn RegistryAdapter>,
        policy: Arc<dyn PolicyAdapter>,
        config: EngineConfig,
    ) -> Self {
        Self {
            persistence,
            registry,
            policy,
            adapters: RwLock::new(HashMap::new()),
            runtime: Arc::new(PluginRuntime::new()),
            http_guard: HttpGuard::new(),
            secrets: config.secrets.unwrap_or_else(SecretBox::generate_random),
            host_admins: config.host_admins,
            circuits: RwLock::new(HashMap::new()),
        }
    }

    pub fn register_adapter(&self, adapter: Arc<dyn PlatformAdapter>) {
        if let Ok(mut guard) = self.adapters.write() {
            guard.insert(adapter.instance_id().to_string(), adapter);
        }
    }

    pub fn adapter(&self, instance_id: &str) -> Result<Arc<dyn PlatformAdapter>> {
        let guard = self
            .adapters
            .read()
            .map_err(|e| CoreError::Platform(format!("adapter lock poisoned: {e}")))?;
        guard
            .get(instance_id)
            .cloned()
            .ok_or_else(|| CoreError::Platform(format!("unknown adapter instance '{instance_id}'")))
    }

    pub fn adapter_count(&self) -> usize {
        self.adapters.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn persistence(&self) -> &dyn PersistenceAdapter {
        self.persistence.as_ref()
    }

    pub fn registry(&self) -> &dyn RegistryAdapter {
        self.registry.as_ref()
    }

    pub fn policy(&self) -> &dyn PolicyAdapter {
        self.policy.as_ref()
    }

    pub fn runtime(&self) -> &PluginRuntime {
        self.runtime.as_ref()
    }

    pub fn secrets(&self) -> &SecretBox {
        &self.secrets
    }

    /// Resolve a sender's 3-tier role using the unified room model
    /// (DM = 1-member room where sole user is automatically `room_admin`).
    pub fn resolve_role(&self, room_kind: RoomKind, sender: &Sender) -> Role {
        if self.host_admins.contains(&sender.user_id) {
            Role::HostAdmin
        } else if room_kind == RoomKind::Dm || sender.is_platform_admin {
            Role::RoomAdmin
        } else {
            Role::Member
        }
    }

    pub fn reset_circuit_breaker(&self, room_id: &str, plugin_id: &str) {
        if let Ok(mut guard) = self.circuits.write() {
            guard.remove(&(room_id.to_string(), plugin_id.to_string()));
        }
    }

    pub(crate) async fn send_text_reply(
        &self,
        room: &RoomKey,
        text: String,
        reply_to_message_id: Option<String>,
    ) -> Result<Option<String>> {
        let adapter = self.adapter(&room.adapter_instance_id)?;
        let receipt = adapter
            .execute(PlatformAction::SendMessage {
                room: room.clone(),
                text,
                reply_to_message_id,
                mentions: vec![],
                media: None,
            })
            .await?;
        Ok(receipt.message_id)
    }

    /// Process a single normalized `RoomEvent` through Malabar's 3-stage dispatch pipeline.
    pub async fn handle_event(&self, event: RoomEvent) -> Result<()> {
        match &event.kind {
            RoomEventKind::Message(msg) => self.handle_message(&event, msg).await,
            RoomEventKind::MemberJoin {
                user_id,
                display_name,
                timestamp,
            } => {
                let payload = json!({
                    "userId": user_id,
                    "displayName": display_name,
                    "timestamp": timestamp.to_rfc3339(),
                });
                self.dispatch_passive_hook(
                    &event,
                    HookKind::OnMemberJoin,
                    "onMemberJoin",
                    payload,
                    None,
                    None,
                )
                .await
            }
            RoomEventKind::MemberLeave {
                user_id,
                display_name,
                timestamp,
            } => {
                let payload = json!({
                    "userId": user_id,
                    "displayName": display_name,
                    "timestamp": timestamp.to_rfc3339(),
                });
                self.dispatch_passive_hook(
                    &event,
                    HookKind::OnMemberLeave,
                    "onMemberLeave",
                    payload,
                    None,
                    None,
                )
                .await
            }
            RoomEventKind::Reaction {
                message_id,
                sender,
                emoji,
                timestamp,
            } => {
                let role = self.resolve_role(event.room_kind, sender);
                let payload = json!({
                    "messageId": message_id,
                    "emoji": emoji,
                    "senderId": sender.user_id,
                    "timestamp": timestamp.to_rfc3339(),
                });
                self.dispatch_passive_hook(
                    &event,
                    HookKind::OnReaction,
                    "onReaction",
                    payload,
                    Some(sender_meta(sender, role)),
                    None,
                )
                .await
            }
        }
    }

    async fn handle_message(&self, event: &RoomEvent, msg: &IncomingMessage) -> Result<()> {
        let room_id = event.room.canonical_id();
        let settings = self.persistence.get_room_settings(&room_id).await?;
        let prefix = settings.prefix;
        let role = self.resolve_role(event.room_kind, &msg.sender);
        let text = msg.text.trim();

        // Allow `!secret <CODE> <VALUE>` in DMs even if the room has a custom prefix.
        if event.room_kind == RoomKind::Dm
            && let Some(rest) = text.strip_prefix("!secret ")
        {
            return handle_control_command(self, event, msg, role, &prefix, "secret", rest).await;
        }

        // ====================================================================
        // Stage 1: Explicit command (`<prefix>cmd` or `<prefix>plugin:cmd`)
        // ====================================================================
        if let Some((raw_cmd, args)) = parse_prefixed_command(text, &prefix) {
            if !raw_cmd.contains(':') && is_builtin_command(&raw_cmd) {
                return handle_control_command(self, event, msg, role, &prefix, &raw_cmd, args)
                    .await;
            }

            if let Some((plugin_state, loaded, cmd_name)) =
                self.resolve_plugin_command(&room_id, &raw_cmd).await?
            {
                if let Some(reason) = &plugin_state.paused_reason {
                    self.send_text_reply(
                        &event.room,
                        format!(
                            "⏸️ Plugin `{}` is paused in this room ({reason}). A Room Admin can run `{prefix}enable {}` or `{prefix}purge {}`.",
                            plugin_state.plugin_id, plugin_state.plugin_id, plugin_state.plugin_id
                        ),
                        Some(msg.message_id.clone()),
                    )
                    .await?;
                    return Ok(());
                }

                // Check command-level admin_only guard
                if let Some(spec) = loaded.manifest.commands.iter().find(|c| c.name == cmd_name)
                    && spec.admin_only
                    && role < Role::RoomAdmin
                {
                    self.send_text_reply(
                        &event.room,
                        format!("🔒 Command `{prefix}{cmd_name}` requires Room Admin permissions."),
                        Some(msg.message_id.clone()),
                    )
                    .await?;
                    return Ok(());
                }

                // Ensure version upgrade / migration is handled before execution
                if !self
                    .ensure_version_synced(
                        &event.room,
                        event.room_kind,
                        &prefix,
                        &plugin_state,
                        &loaded,
                    )
                    .await?
                {
                    return Ok(());
                }

                let argv: Vec<String> = args.split_whitespace().map(ToString::to_string).collect();
                let inv = PluginInvocation::Command {
                    name: cmd_name,
                    args: args.to_string(),
                    argv,
                };
                self.invoke_plugin_with_breaker(
                    &event.room,
                    event.room_kind,
                    &prefix,
                    &loaded,
                    inv,
                    Some(sender_meta(&msg.sender, role)),
                    Some(message_to_json(msg)),
                    Some(msg.message_id.clone()),
                )
                .await?;
                return Ok(());
            }
        }

        // ====================================================================
        // Stage 2: Quoted-reply to a tracked bot message (`reply_to_message_id`)
        // ====================================================================
        if let Some(reply_to) = &msg.reply_to_message_id {
            let now = Utc::now();
            if let Some(session) = self
                .persistence
                .get_reply_session(&room_id, reply_to, now)
                .await?
            {
                let allowed_user = session
                    .only_user_id
                    .as_deref()
                    .is_none_or(|uid| uid == msg.sender.user_id);

                if allowed_user
                    && let Some(state) = self
                        .persistence
                        .get_room_plugin(&room_id, &session.plugin_id)
                        .await?
                    && state.enabled
                    && state.paused_reason.is_none()
                    && let Ok(loaded) = self.registry.load(&session.plugin_id).await
                {
                    if session.single_use {
                        self.persistence
                            .delete_reply_session(&room_id, reply_to)
                            .await?;
                    }
                    if self
                        .ensure_version_synced(
                            &event.room,
                            event.room_kind,
                            &prefix,
                            &state,
                            &loaded,
                        )
                        .await?
                    {
                        let msg_json = message_to_json(msg);
                        let inv = PluginInvocation::Reply {
                            session_id: session.session_id,
                            message: msg_json.clone(),
                        };
                        self.invoke_plugin_with_breaker(
                            &event.room,
                            event.room_kind,
                            &prefix,
                            &loaded,
                            inv,
                            Some(sender_meta(&msg.sender, role)),
                            Some(msg_json),
                            Some(msg.message_id.clone()),
                        )
                        .await?;
                    }
                    return Ok(());
                }
            }
        }

        // ====================================================================
        // Stage 3: Passive hooks (`onMessage` only for plugins declaring it)
        // ====================================================================
        self.dispatch_passive_hook(
            event,
            HookKind::OnMessage,
            "onMessage",
            message_to_json(msg),
            Some(sender_meta(&msg.sender, role)),
            Some(message_to_json(msg)),
        )
        .await
    }

    async fn resolve_plugin_command(
        &self,
        room_id: &str,
        raw_cmd: &str,
    ) -> Result<Option<(RoomPluginState, LoadedPlugin, String)>> {
        let states = self.persistence.list_room_plugins(room_id).await?;

        // Case A: Explicit qualified `plugin:cmd`
        if let Some((plugin_id, cmd_name)) = raw_cmd.split_once(':') {
            let Some(state) = states
                .into_iter()
                .find(|s| s.plugin_id == plugin_id && s.enabled)
            else {
                return Ok(None);
            };
            let Ok(loaded) = self.registry.load(plugin_id).await else {
                return Ok(None);
            };
            if loaded.manifest.commands.iter().any(|c| c.name == cmd_name) {
                return Ok(Some((state, loaded, cmd_name.to_string())));
            }
            return Ok(None);
        }

        // Case B: Room alias override (`bare_cmd -> plugin:cmd`)
        let aliases = self.persistence.list_aliases(room_id).await?;
        if let Some((_, target)) = aliases.into_iter().find(|(bare, _)| bare == raw_cmd)
            && let Some((plugin_id, cmd_name)) = target.split_once(':')
            && let Some(state) = states
                .iter()
                .find(|s| s.plugin_id == plugin_id && s.enabled)
                .cloned()
            && let Ok(loaded) = self.registry.load(plugin_id).await
            && loaded.manifest.commands.iter().any(|c| c.name == cmd_name)
        {
            return Ok(Some((state, loaded, cmd_name.to_string())));
        }

        // Case C: First-enabled plugin in room declaring `raw_cmd` wins
        for state in states.into_iter().filter(|s| s.enabled) {
            let Ok(loaded) = self.registry.load(&state.plugin_id).await else {
                continue;
            };
            if loaded.manifest.commands.iter().any(|c| c.name == raw_cmd) {
                return Ok(Some((state, loaded, raw_cmd.to_string())));
            }
        }
        Ok(None)
    }

    async fn dispatch_passive_hook(
        &self,
        event: &RoomEvent,
        hook_kind: HookKind,
        hook_name: &str,
        payload: Value,
        sender: Option<SenderMeta>,
        message: Option<Value>,
    ) -> Result<()> {
        let room_id = event.room.canonical_id();
        let settings = self.persistence.get_room_settings(&room_id).await?;
        let states = self.persistence.list_room_plugins(&room_id).await?;

        for state in states
            .into_iter()
            .filter(|s| s.enabled && s.paused_reason.is_none())
        {
            let Ok(loaded) = self.registry.load(&state.plugin_id).await else {
                continue;
            };
            if !loaded.manifest.requires.hooks.contains(&hook_kind) {
                continue;
            }
            if !self
                .ensure_version_synced(
                    &event.room,
                    event.room_kind,
                    &settings.prefix,
                    &state,
                    &loaded,
                )
                .await?
            {
                continue;
            }
            let inv = PluginInvocation::Hook {
                hook_name: hook_name.to_string(),
                event: payload.clone(),
            };
            let _ = self
                .invoke_plugin_with_breaker(
                    &event.room,
                    event.room_kind,
                    &settings.prefix,
                    &loaded,
                    inv,
                    sender.clone(),
                    message.clone(),
                    None,
                )
                .await;
        }
        Ok(())
    }

    /// Semver upgrade & major-version migration check for a `(room, plugin)` binding.
    /// Returns `true` if the plugin is ready to run, or `false` if paused due to failed migration.
    async fn ensure_version_synced(
        &self,
        room: &RoomKey,
        room_kind: RoomKind,
        prefix: &str,
        state: &RoomPluginState,
        loaded: &LoadedPlugin,
    ) -> Result<bool> {
        if state.installed_version == loaded.manifest.version {
            return Ok(true);
        }

        let room_id = room.canonical_id();
        let old_ver = state.installed_version.clone();
        let new_ver = loaded.manifest.version.clone();

        // Patch / minor upgrade: seamless
        if new_ver.major == old_ver.major {
            let mut updated = state.clone();
            updated.installed_version = new_ver.clone();
            self.persistence.upsert_room_plugin(&updated).await?;
            self.persistence
                .append_audit(&AuditEntry {
                    room_id,
                    plugin_id: Some(loaded.manifest.id.clone()),
                    level: "info".into(),
                    event: "plugin_upgraded".into(),
                    detail: format!("seamless upgrade v{old_ver} -> v{new_ver}"),
                    created_at: Utc::now(),
                })
                .await?;
            return Ok(true);
        }

        // Major version upgrade: run `plugin.migrate(ctx, fromVersion)`
        let config_map = self.load_decrypted_config(&room_id, loaded).await?;
        let inv_ctx = InvocationContext {
            plugin_id: loaded.manifest.id.clone(),
            room_id: room_id.clone(),
            room_kind,
            prefix: prefix.to_string(),
            sender: None,
            message: None,
            config: config_map,
        };
        let limits = self.policy.sandbox_limits(&room_id, &loaded.manifest.id);
        let bridge = self.build_host_bridge(room, loaded, limits).await?;

        match self
            .runtime
            .execute(
                loaded,
                PluginInvocation::Migrate {
                    from_version: old_ver.to_string(),
                },
                inv_ctx,
                limits,
                bridge,
            )
            .await
        {
            Ok(_) => {
                let mut updated = state.clone();
                updated.installed_version = new_ver.clone();
                updated.paused_reason = None;
                self.persistence.upsert_room_plugin(&updated).await?;
                self.persistence
                    .append_audit(&AuditEntry {
                        room_id,
                        plugin_id: Some(loaded.manifest.id.clone()),
                        level: "info".into(),
                        event: "plugin_migrated".into(),
                        detail: format!("migrated v{old_ver} -> v{new_ver}"),
                        created_at: Utc::now(),
                    })
                    .await?;
                Ok(true)
            }
            Err(err) => {
                let reason = format!("major upgrade v{old_ver} -> v{new_ver} failed migration");
                let mut paused = state.clone();
                paused.paused_reason = Some(reason.clone());
                self.persistence.upsert_room_plugin(&paused).await?;
                self.persistence
                    .set_jobs_paused(&room_id, &loaded.manifest.id, true)
                    .await?;
                self.persistence
                    .append_audit(&AuditEntry {
                        room_id,
                        plugin_id: Some(loaded.manifest.id.clone()),
                        level: "error".into(),
                        event: "plugin_migration_failed".into(),
                        detail: format!("{reason}: {err}"),
                        created_at: Utc::now(),
                    })
                    .await?;
                let _ = self
                    .send_text_reply(
                        room,
                        format!(
                            "⚠️ Plugin `{}` upgraded from v{old_ver} to v{new_ver} and could not auto-migrate ({err}).\nIt has been paused in this room. A Room Admin can run `{prefix}purge {}` then `{prefix}enable {}` to reset it.",
                            loaded.manifest.id, loaded.manifest.id, loaded.manifest.id
                        ),
                        None,
                    )
                    .await;
                Ok(false)
            }
        }
    }

    /// Check all enabled room-plugin bindings for semver upgrades (used by `!host reload`).
    pub async fn check_all_upgrades(&self) -> Result<Vec<String>> {
        let all = self.persistence.list_all_room_plugins().await?;
        self.apply_upgrade_checks(all).await
    }

    /// Check all rooms running `plugin_id` for semver upgrades (used by `!host upgrade`).
    pub async fn check_upgrades_for_plugin(&self, plugin_id: &str) -> Result<Vec<String>> {
        let all = self
            .persistence
            .list_all_room_plugins()
            .await?
            .into_iter()
            .filter(|s| s.plugin_id == plugin_id)
            .collect();
        self.apply_upgrade_checks(all).await
    }

    async fn apply_upgrade_checks(&self, states: Vec<RoomPluginState>) -> Result<Vec<String>> {
        let mut notes = Vec::new();
        for st in states.into_iter().filter(|s| s.enabled) {
            let Ok(loaded) = self.registry.load(&st.plugin_id).await else {
                continue;
            };
            if st.installed_version == loaded.manifest.version {
                continue;
            }
            let Some(room_key) = RoomKey::from_canonical_id(&st.room_id) else {
                continue;
            };
            let settings = self.persistence.get_room_settings(&st.room_id).await?;
            let old = st.installed_version.clone();
            let ok = self
                .ensure_version_synced(&room_key, RoomKind::Group, &settings.prefix, &st, &loaded)
                .await?;
            if ok {
                notes.push(format!(
                    "✅ Upgraded `{}` v{old} → v{} in room `{}`",
                    st.plugin_id, loaded.manifest.version, room_key.remote_room_id
                ));
            } else {
                notes.push(format!(
                    "⚠️ Paused `{}` in room `{}` (major upgrade v{old} → v{} needs reset)",
                    st.plugin_id, room_key.remote_room_id, loaded.manifest.version
                ));
            }
        }
        Ok(notes)
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_plugin_with_breaker(
        &self,
        room: &RoomKey,
        room_kind: RoomKind,
        prefix: &str,
        loaded: &LoadedPlugin,
        invocation: PluginInvocation,
        sender: Option<SenderMeta>,
        message: Option<Value>,
        reply_to_msg_id: Option<String>,
    ) -> Result<()> {
        let room_id = room.canonical_id();
        let config_map = self.load_decrypted_config(&room_id, loaded).await?;
        let inv_ctx = InvocationContext {
            plugin_id: loaded.manifest.id.clone(),
            room_id: room_id.clone(),
            room_kind,
            prefix: prefix.to_string(),
            sender,
            message,
            config: config_map,
        };
        let limits = self.policy.sandbox_limits(&room_id, &loaded.manifest.id);
        let bridge = self.build_host_bridge(room, loaded, limits).await?;

        let is_interactive = matches!(
            invocation,
            PluginInvocation::Command { .. } | PluginInvocation::Reply { .. }
        );

        match self
            .runtime
            .execute(loaded, invocation, inv_ctx, limits, bridge)
            .await
        {
            Ok(_) => {
                self.reset_circuit_breaker(&room_id, &loaded.manifest.id);
                Ok(())
            }
            Err(err) => {
                let tripped = self
                    .record_failure_and_maybe_trip(room, prefix, &loaded.manifest.id, &err)
                    .await?;
                if !tripped && is_interactive {
                    let _ = self
                        .send_text_reply(
                            room,
                            format!("⚠️ `{}` encountered an error: {err}", loaded.manifest.id),
                            reply_to_msg_id,
                        )
                        .await;
                }
                Ok(())
            }
        }
    }

    /// Record a plugin failure and trip the per-`(plugin, room)` circuit breaker at 5 failures in 5m.
    /// Returns `true` if the breaker just tripped (and already notified the room once).
    async fn record_failure_and_maybe_trip(
        &self,
        room: &RoomKey,
        prefix: &str,
        plugin_id: &str,
        err: &CoreError,
    ) -> Result<bool> {
        let room_id = room.canonical_id();
        let now = Utc::now();
        let cutoff = now - Duration::seconds(CIRCUIT_BREAKER_WINDOW_SECS);

        let should_trip = {
            let mut guard = self
                .circuits
                .write()
                .map_err(|e| CoreError::PluginRuntime(format!("circuit lock poisoned: {e}")))?;
            let entry = guard
                .entry((room_id.clone(), plugin_id.to_string()))
                .or_default();
            entry.failures.retain(|ts| *ts >= cutoff);
            entry.failures.push(now);
            if entry.failures.len() >= CIRCUIT_BREAKER_THRESHOLD {
                entry.failures.clear();
                true
            } else {
                false
            }
        };

        self.persistence
            .append_audit(&AuditEntry {
                room_id: room_id.clone(),
                plugin_id: Some(plugin_id.to_string()),
                level: if should_trip { "error" } else { "warn" }.into(),
                event: if should_trip {
                    "circuit_breaker_tripped"
                } else {
                    "plugin_error"
                }
                .into(),
                detail: err.to_string(),
                created_at: now,
            })
            .await?;

        if !should_trip {
            return Ok(false);
        }

        // Auto-pause only this `(plugin, room)` and notify room ONCE.
        if let Some(mut state) = self
            .persistence
            .get_room_plugin(&room_id, plugin_id)
            .await?
            && state.paused_reason.is_none()
        {
            state.paused_reason =
                Some("auto-paused after 5 consecutive failures within 5 minutes".into());
            self.persistence.upsert_room_plugin(&state).await?;
            self.persistence
                .set_jobs_paused(&room_id, plugin_id, true)
                .await?;
            let _ = self
                .send_text_reply(
                    room,
                    format!(
                        "⚠️ Plugin `{plugin_id}` has been automatically paused in this room after {CIRCUIT_BREAKER_THRESHOLD} consecutive errors (last error: {err}).\nA Room Admin can run `{prefix}enable {plugin_id}` to resume it."
                    ),
                    None,
                )
                .await;
        }
        Ok(true)
    }

    async fn load_decrypted_config(
        &self,
        room_id: &str,
        loaded: &LoadedPlugin,
    ) -> Result<HashMap<String, Value>> {
        let stored: HashMap<String, Value> = self
            .persistence
            .get_all_config(room_id, &loaded.manifest.id)
            .await?
            .into_iter()
            .collect();
        let mut out = HashMap::new();
        for spec in &loaded.manifest.config {
            if let Some(val) = stored.get(&spec.key) {
                if spec.secret && SecretBox::is_encrypted_value(val) {
                    let plain =
                        self.secrets
                            .decrypt_value(room_id, &loaded.manifest.id, &spec.key, val)?;
                    out.insert(spec.key.clone(), plain);
                } else {
                    out.insert(spec.key.clone(), val.clone());
                }
            } else if let Some(default_val) = &spec.default {
                out.insert(spec.key.clone(), default_val.clone());
            }
        }
        Ok(out)
    }

    async fn build_host_bridge(
        &self,
        room: &RoomKey,
        loaded: &LoadedPlugin,
        limits: crate::types::SandboxLimits,
    ) -> Result<Arc<dyn PluginHostBridge>> {
        let adapter = self.adapter(&room.adapter_instance_id)?;
        let room_id = room.canonical_id();
        let wildcard_approved = if loaded.manifest.requires.has_http_wildcard() {
            self.policy
                .allow_http_wildcard(&room_id, &loaded.manifest.id)
                .await
                .is_ok()
        } else {
            false
        };
        Ok(Arc::new(EngineHostBridge {
            room: room.clone(),
            room_id,
            plugin_id: loaded.manifest.id.clone(),
            allowed_http_domains: loaded.manifest.requires.http.clone(),
            wildcard_approved,
            limits,
            adapter,
            persistence: Arc::clone(&self.persistence),
            policy: Arc::clone(&self.policy),
            http_guard: self.http_guard.clone(),
        }))
    }

    // ========================================================================
    // Persisted Scheduler & Type-Aware Missed-Job Recovery
    // ========================================================================

    /// Run once on host startup: type-aware missed-job recovery.
    /// - One-shot timers within grace window (default 1h) fire once to catch up.
    /// - One-shot timers past their grace window are dropped and logged.
    /// - Cron jobs NEVER burst-replay; they advance cleanly to their next future tick.
    pub async fn recover_missed_jobs(&self, now: DateTime<Utc>) -> Result<usize> {
        let overdue = self.persistence.due_jobs(now).await?;
        let mut fired_catchups = 0;

        for job in overdue {
            match classify_missed_job(&job, now)? {
                RecoveryDisposition::FireCatchUp => {
                    self.persistence
                        .delete_job(&job.room_id, &job.plugin_id, &job.job_id)
                        .await?;
                    if self.execute_scheduled_job(&job).await? {
                        fired_catchups += 1;
                    }
                }
                RecoveryDisposition::DropExpired {
                    overdue_secs,
                    grace_secs,
                } => {
                    self.persistence
                        .delete_job(&job.room_id, &job.plugin_id, &job.job_id)
                        .await?;
                    self.persistence
                        .append_audit(&AuditEntry {
                            room_id: job.room_id.clone(),
                            plugin_id: Some(job.plugin_id.clone()),
                            level: "info".into(),
                            event: "scheduler_oneshot_dropped".into(),
                            detail: format!(
                                "dropped expired one-shot job '{}' (overdue {}s > grace {}s)",
                                job.name, overdue_secs, grace_secs
                            ),
                            created_at: now,
                        })
                        .await?;
                }
                RecoveryDisposition::AdvanceCron { next_run_at } => {
                    self.persistence
                        .update_job_next_run(&job.room_id, &job.plugin_id, &job.job_id, next_run_at)
                        .await?;
                    self.persistence
                        .append_audit(&AuditEntry {
                            room_id: job.room_id.clone(),
                            plugin_id: Some(job.plugin_id.clone()),
                            level: "info".into(),
                            event: "scheduler_cron_advanced".into(),
                            detail: format!(
                                "skipped missed ticks for cron job '{}'; next run at {}",
                                job.name,
                                next_run_at.to_rfc3339()
                            ),
                            created_at: now,
                        })
                        .await?;
                }
            }
        }
        Ok(fired_catchups)
    }

    /// Execute all currently due jobs (called periodically by background scheduler loop).
    pub async fn tick_scheduler(&self, now: DateTime<Utc>) -> Result<usize> {
        let due = self.persistence.due_jobs(now).await?;
        let mut executed = 0;

        for job in due {
            match &job.schedule {
                JobSchedule::OneShot { .. } => {
                    self.persistence
                        .delete_job(&job.room_id, &job.plugin_id, &job.job_id)
                        .await?;
                }
                JobSchedule::Cron { expr } => {
                    let next = parse_cron_next(expr, now)?;
                    self.persistence
                        .update_job_next_run(&job.room_id, &job.plugin_id, &job.job_id, next)
                        .await?;
                }
            }
            if self.execute_scheduled_job(&job).await? {
                executed += 1;
            }
        }
        Ok(executed)
    }

    /// Spawn a background Tokio task that recovers missed jobs once, then ticks every `interval`.
    /// Drop or send `true` on the returned shutdown sender to stop it cleanly.
    pub fn spawn_scheduler(
        self: &Arc<Self>,
        interval: StdDuration,
    ) -> (watch::Sender<bool>, JoinHandle<()>) {
        let engine = Arc::clone(self);
        let (tx, mut rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            if let Err(e) = engine.recover_missed_jobs(Utc::now()).await {
                tracing::warn!("scheduler recovery error: {e}");
            }
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(e) = engine.tick_scheduler(Utc::now()).await {
                            tracing::warn!("scheduler tick error: {e}");
                        }
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        (tx, handle)
    }

    async fn execute_scheduled_job(&self, job: &ScheduledJob) -> Result<bool> {
        let Some(state) = self
            .persistence
            .get_room_plugin(&job.room_id, &job.plugin_id)
            .await?
        else {
            return Ok(false);
        };
        if !state.enabled || state.paused_reason.is_some() {
            return Ok(false);
        }
        let Some(room_key) = RoomKey::from_canonical_id(&job.room_id) else {
            return Ok(false);
        };
        let Ok(loaded) = self.registry.load(&job.plugin_id).await else {
            return Ok(false);
        };
        let settings = self.persistence.get_room_settings(&job.room_id).await?;
        let inv = PluginInvocation::Schedule {
            job_id: job.job_id.clone(),
            name: job.name.clone(),
            payload: job.payload.clone(),
        };
        self.invoke_plugin_with_breaker(
            &room_key,
            RoomKind::Group,
            &settings.prefix,
            &loaded,
            inv,
            None,
            None,
            None,
        )
        .await?;
        Ok(true)
    }
}

struct EngineHostBridge {
    room: RoomKey,
    room_id: String,
    plugin_id: String,
    allowed_http_domains: Vec<String>,
    wildcard_approved: bool,
    limits: crate::types::SandboxLimits,
    adapter: Arc<dyn PlatformAdapter>,
    persistence: Arc<dyn PersistenceAdapter>,
    policy: Arc<dyn PolicyAdapter>,
    http_guard: HttpGuard,
}

#[async_trait]
impl PluginHostBridge for EngineHostBridge {
    async fn reply(&self, text: String, opts: ReplyOptions) -> Result<Option<String>> {
        let receipt = self
            .adapter
            .execute(PlatformAction::SendMessage {
                room: self.room.clone(),
                text,
                reply_to_message_id: opts.reply_to,
                mentions: opts.mentions,
                media: opts.media,
            })
            .await?;
        Ok(receipt.message_id)
    }

    async fn reply_and_bind(
        &self,
        text: String,
        opts: BindSessionOptions,
    ) -> Result<Option<String>> {
        let receipt = self
            .adapter
            .execute(PlatformAction::SendMessage {
                room: self.room.clone(),
                text,
                reply_to_message_id: None,
                mentions: opts.mentions,
                media: None,
            })
            .await?;
        if let Some(msg_id) = &receipt.message_id {
            let ttl = i64::try_from(opts.ttl_seconds).unwrap_or(3600).max(1);
            let session = ReplySession {
                message_id: msg_id.clone(),
                room_id: self.room_id.clone(),
                plugin_id: self.plugin_id.clone(),
                session_id: opts.session_id,
                only_user_id: opts.only_user_id,
                single_use: opts.single_use,
                expires_at: Utc::now() + Duration::seconds(ttl),
            };
            self.persistence.bind_reply_session(&session).await?;
        }
        Ok(receipt.message_id)
    }

    async fn react(&self, message_id: String, emoji: String) -> Result<()> {
        self.adapter
            .execute(PlatformAction::React {
                room: self.room.clone(),
                message_id,
                emoji,
            })
            .await?;
        Ok(())
    }

    async fn delete_message(&self, message_id: String) -> Result<()> {
        self.adapter
            .execute(PlatformAction::DeleteMessage {
                room: self.room.clone(),
                message_id,
            })
            .await?;
        Ok(())
    }

    async fn send_poll(
        &self,
        question: String,
        options: Vec<String>,
        allow_multiple: bool,
    ) -> Result<Option<String>> {
        let receipt = self
            .adapter
            .execute(PlatformAction::SendPoll {
                room: self.room.clone(),
                question,
                options,
                allow_multiple,
            })
            .await?;
        Ok(receipt.message_id)
    }

    async fn send_dm(&self, user_id: String, text: String) -> Result<()> {
        self.adapter
            .execute(PlatformAction::SendDm {
                adapter_instance_id: self.room.adapter_instance_id.clone(),
                platform: self.room.platform.clone(),
                user_id,
                text,
            })
            .await?;
        Ok(())
    }

    async fn store_get(&self, key: String) -> Result<Option<Value>> {
        self.persistence
            .kv_get(&self.room_id, &self.plugin_id, &key, Utc::now())
            .await
    }

    async fn store_set(&self, key: String, value: Value, ttl_seconds: Option<u64>) -> Result<()> {
        let now = Utc::now();
        let current_keys = self
            .persistence
            .kv_count(&self.room_id, &self.plugin_id, now)
            .await?;
        let val_bytes = serde_json::to_vec(&value).map(|v| v.len()).unwrap_or(0);
        self.policy
            .allow_store_write(&self.room_id, &self.plugin_id, current_keys, val_bytes)
            .await?;
        let expires_at =
            ttl_seconds.map(|s| now + Duration::seconds(i64::try_from(s).unwrap_or(0)));
        self.persistence
            .kv_set(&self.room_id, &self.plugin_id, &key, value, expires_at)
            .await
    }

    async fn store_delete(&self, key: String) -> Result<()> {
        self.persistence
            .kv_delete(&self.room_id, &self.plugin_id, &key)
            .await
    }

    async fn store_list_keys(&self, prefix: Option<String>) -> Result<Vec<String>> {
        self.persistence
            .kv_list_keys(
                &self.room_id,
                &self.plugin_id,
                prefix.as_deref(),
                Utc::now(),
            )
            .await
    }

    async fn schedule_after(
        &self,
        delay_seconds: u64,
        name: String,
        payload: Value,
        max_delay_seconds: Option<u64>,
    ) -> Result<String> {
        let run_at = Utc::now() + Duration::seconds(i64::try_from(delay_seconds).unwrap_or(0));
        self.upsert_scheduled_job(
            name,
            payload,
            JobSchedule::OneShot {
                run_at,
                max_delay_secs: max_delay_seconds,
            },
            run_at,
        )
        .await
    }

    async fn schedule_at(
        &self,
        iso_timestamp: String,
        name: String,
        payload: Value,
        max_delay_seconds: Option<u64>,
    ) -> Result<String> {
        let run_at = DateTime::parse_from_rfc3339(&iso_timestamp)
            .map_err(|e| CoreError::InvalidSchedule(format!("invalid ISO timestamp: {e}")))?
            .with_timezone(&Utc);
        self.upsert_scheduled_job(
            name,
            payload,
            JobSchedule::OneShot {
                run_at,
                max_delay_secs: max_delay_seconds,
            },
            run_at,
        )
        .await
    }

    async fn schedule_cron(&self, expr: String, name: String, payload: Value) -> Result<String> {
        let next_run_at = parse_cron_next(&expr, Utc::now())?;
        self.upsert_scheduled_job(name, payload, JobSchedule::Cron { expr }, next_run_at)
            .await
    }

    async fn schedule_cancel(&self, job_id: String) -> Result<bool> {
        self.persistence
            .delete_job(&self.room_id, &self.plugin_id, &job_id)
            .await
    }

    async fn schedule_list(&self) -> Result<Vec<Value>> {
        let jobs = self
            .persistence
            .list_jobs(&self.room_id, &self.plugin_id)
            .await?;
        Ok(jobs
            .into_iter()
            .map(|j| {
                json!({
                    "id": j.job_id,
                    "name": j.name,
                    "nextRunAt": j.next_run_at.to_rfc3339(),
                    "paused": j.paused,
                    "payload": j.payload,
                })
            })
            .collect())
    }

    async fn http_fetch(&self, req: HttpRequest) -> Result<HttpResponse> {
        self.http_guard
            .execute(
                req,
                &self.allowed_http_domains,
                self.wildcard_approved,
                self.limits,
            )
            .await
    }
}

impl EngineHostBridge {
    async fn upsert_scheduled_job(
        &self,
        name: String,
        payload: Value,
        schedule: JobSchedule,
        next_run_at: DateTime<Utc>,
    ) -> Result<String> {
        let existing = self
            .persistence
            .list_jobs(&self.room_id, &self.plugin_id)
            .await?;
        self.policy
            .allow_schedule_job(&self.room_id, &self.plugin_id, existing.len())
            .await?;
        let job_id = Uuid::new_v4().simple().to_string()[..12].to_string();
        let job = ScheduledJob {
            job_id: job_id.clone(),
            room_id: self.room_id.clone(),
            plugin_id: self.plugin_id.clone(),
            name,
            payload,
            schedule,
            next_run_at,
            paused: false,
        };
        self.persistence.upsert_job(&job).await?;
        Ok(job_id)
    }
}

fn parse_prefixed_command<'a>(text: &'a str, prefix: &str) -> Option<(String, &'a str)> {
    let rest = text.strip_prefix(prefix)?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        return None;
    }
    let (token, args) = match rest.find(char::is_whitespace) {
        Some(idx) => (&rest[..idx], rest[idx..].trim_start()),
        None => (rest, ""),
    };
    let cmd = token.to_ascii_lowercase();
    let valid = cmd
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == ':');
    if !valid || cmd.starts_with(':') || cmd.ends_with(':') {
        return None;
    }
    Some((cmd, args))
}

fn sender_meta(sender: &Sender, role: Role) -> SenderMeta {
    SenderMeta {
        id: sender.user_id.clone(),
        name: sender
            .display_name
            .clone()
            .unwrap_or_else(|| sender.user_id.clone()),
        role,
        is_admin: role >= Role::RoomAdmin,
    }
}

fn message_to_json(msg: &IncomingMessage) -> Value {
    json!({
        "id": msg.message_id,
        "text": msg.text,
        "replyToMessageId": msg.reply_to_message_id,
        "mentions": msg.mentions,
        "attachments": msg.attachments,
        "timestamp": msg.timestamp.to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::persistence::MemoryPersistence;
    use crate::ports::AllowAllPolicy;
    use crate::registry::PreBundledRegistry;
    use crate::types::{ActionReceipt, PlatformCapability};

    use super::*;

    struct MockPlatform {
        id: String,
        platform: String,
        caps: HashSet<PlatformCapability>,
        actions: Mutex<Vec<PlatformAction>>,
    }

    impl MockPlatform {
        fn new(id: &str, platform: &str, caps: &[PlatformCapability]) -> Self {
            Self {
                id: id.into(),
                platform: platform.into(),
                caps: caps.iter().copied().collect(),
                actions: Mutex::new(Vec::new()),
            }
        }

        fn messages(&self) -> Vec<String> {
            self.actions
                .lock()
                .unwrap()
                .iter()
                .filter_map(|a| match a {
                    PlatformAction::SendMessage { text, .. } => Some(text.clone()),
                    _ => None,
                })
                .collect()
        }

        fn dms(&self) -> Vec<(String, String)> {
            self.actions
                .lock()
                .unwrap()
                .iter()
                .filter_map(|a| match a {
                    PlatformAction::SendDm { user_id, text, .. } => {
                        Some((user_id.clone(), text.clone()))
                    }
                    _ => None,
                })
                .collect()
        }

        fn last_msg_id(&self) -> String {
            format!("bot-{}", self.actions.lock().unwrap().len())
        }
    }

    #[async_trait]
    impl PlatformAdapter for MockPlatform {
        fn instance_id(&self) -> &str {
            &self.id
        }
        fn platform(&self) -> &str {
            &self.platform
        }
        fn capabilities(&self) -> HashSet<PlatformCapability> {
            self.caps.clone()
        }
        async fn execute(&self, action: PlatformAction) -> Result<ActionReceipt> {
            let mut list = self.actions.lock().unwrap();
            list.push(action);
            Ok(ActionReceipt {
                message_id: Some(format!("bot-{}", list.len())),
            })
        }
    }

    fn msg_event(
        room: &RoomKey,
        kind: RoomKind,
        user_id: &str,
        admin: bool,
        text: &str,
        reply_to: Option<&str>,
    ) -> RoomEvent {
        RoomEvent {
            room: room.clone(),
            room_kind: kind,
            kind: RoomEventKind::Message(IncomingMessage {
                message_id: Uuid::new_v4().simple().to_string(),
                sender: Sender {
                    user_id: user_id.into(),
                    display_name: Some(user_id.into()),
                    is_platform_admin: admin,
                },
                text: text.into(),
                reply_to_message_id: reply_to.map(ToString::to_string),
                mentions: vec![],
                attachments: vec![],
                timestamp: Utc::now(),
            }),
        }
    }

    fn setup_engine(
        reg: PreBundledRegistry,
        caps: &[PlatformCapability],
    ) -> (MalabarEngine, Arc<MockPlatform>, RoomKey, RoomKey) {
        let persistence = Arc::new(MemoryPersistence::new());
        let policy = Arc::new(AllowAllPolicy);
        let mut host_admins = HashSet::new();
        host_admins.insert("host1".into());
        let engine = MalabarEngine::new(
            persistence,
            Arc::new(reg),
            policy,
            EngineConfig {
                host_admins,
                secrets: Some(SecretBox::from_passphrase("test-master-key").unwrap()),
            },
        );
        let adapter = Arc::new(MockPlatform::new("sim-1", "simulator", caps));
        engine.register_adapter(adapter.clone());
        let group = RoomKey::new("sim-1", "simulator", "group-1");
        let dm = RoomKey::new("sim-1", "simulator", "dm-admin1");
        (engine, adapter, group, dm)
    }

    #[tokio::test]
    async fn collision_resolution_aliases_and_qualified_commands() {
        let mut reg = PreBundledRegistry::new();
        reg.register_inline(
            &json!({
                "id": "p1", "name": "P1", "version": "1.0.0", "entry": "index.js",
                "commands": [{"name": "roll", "description": "roll 1"}],
                "requires": { "platform": ["send_text"] }
            })
            .to_string(),
            "export default { commands: { roll(ctx) { ctx.reply('from-p1'); } } };",
            true,
        )
        .unwrap();
        reg.register_inline(
            &json!({
                "id": "p2", "name": "P2", "version": "1.0.0", "entry": "index.js",
                "commands": [{"name": "roll", "description": "roll 2"}],
                "requires": { "platform": ["send_text"] }
            })
            .to_string(),
            "export default { commands: { roll(ctx) { ctx.reply('from-p2'); } } };",
            true,
        )
        .unwrap();

        let (engine, adapter, group, _) = setup_engine(reg, &[PlatformCapability::SendText]);

        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable p1",
                None,
            ))
            .await
            .unwrap();
        tokio::time::sleep(StdDuration::from_millis(5)).await;
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable p2",
                None,
            ))
            .await
            .unwrap();

        // First-enabled wins bare `!roll`
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "!roll",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "from-p1");

        // Qualified `!p2:roll` always works
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "!p2:roll",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "from-p2");

        // Room admin remaps `!roll` via `!alias`
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!alias roll p2:roll",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "!roll",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "from-p2");
    }

    #[tokio::test]
    async fn secret_config_refused_in_group_and_completed_via_dm_handoff() {
        let mut reg = PreBundledRegistry::new();
        reg.register_inline(
            &json!({
                "id": "vault", "name": "Vault", "version": "1.0.0", "entry": "index.js",
                "commands": [{"name": "check", "description": "check secret"}],
                "config": [{"key": "api_key", "type": "string", "secret": true, "required": true, "description": "API key"}],
                "requires": { "platform": ["send_text"] }
            })
            .to_string(),
            "export default { commands: { check(ctx) { ctx.reply('len=' + (ctx.config.get('api_key') || '').length); } } };",
            true,
        )
        .unwrap();

        let (engine, adapter, group, dm) = setup_engine(
            reg,
            &[PlatformCapability::SendText, PlatformCapability::DmInitiate],
        );
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin1",
                true,
                "!enable vault",
                None,
            ))
            .await
            .unwrap();

        // Attempt to set secret in group -> refused + DM handoff sent
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin1",
                true,
                "!config vault api_key leaked-secret",
                None,
            ))
            .await
            .unwrap();
        let group_reply = adapter.messages().last().unwrap().clone();
        assert!(group_reply.contains("cannot be set in a group chat"));
        assert!(!group_reply.contains("leaked-secret"));

        // Extract code from DM sent to admin1
        let dms = adapter.dms();
        assert_eq!(dms.len(), 1);
        assert_eq!(dms[0].0, "admin1");
        let code = dms[0]
            .1
            .split("!secret ")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();

        // Complete handoff in DM
        engine
            .handle_event(msg_event(
                &dm,
                RoomKind::Dm,
                "admin1",
                false,
                &format!("!secret {code} super-secret-val"),
                None,
            ))
            .await
            .unwrap();
        assert!(adapter.messages().last().unwrap().contains("••••"));

        // Group `!config vault` shows masked secret only
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin1",
                true,
                "!config vault",
                None,
            ))
            .await
            .unwrap();
        let cfg_view = adapter.messages().last().unwrap().clone();
        assert!(cfg_view.contains("••••"));
        assert!(!cfg_view.contains("super-secret-val"));

        // Plugin receives decrypted value in group
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "!check",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "len=16");
    }

    #[tokio::test]
    async fn capability_mismatch_and_room_scope_enforced_on_enable() {
        let mut reg = PreBundledRegistry::new();
        reg.register_inline(
            &json!({
                "id": "pollx", "name": "PollX", "version": "1.0.0", "entry": "index.js",
                "room_scope": "group_only",
                "requires": { "platform": ["polls", "reactions"] }
            })
            .to_string(),
            "export default {};",
            true,
        )
        .unwrap();

        let (engine, adapter, group, dm) = setup_engine(reg, &[PlatformCapability::SendText]);

        // DM rejected due to room_scope
        engine
            .handle_event(msg_event(
                &dm,
                RoomKind::Dm,
                "u1",
                false,
                "!enable pollx",
                None,
            ))
            .await
            .unwrap();
        assert!(
            adapter
                .messages()
                .last()
                .unwrap()
                .contains("group chats only")
        );

        // Group rejected due to missing capabilities
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable pollx",
                None,
            ))
            .await
            .unwrap();
        let reply = adapter.messages().last().unwrap().clone();
        assert!(reply.contains("polls"));
        assert!(reply.contains("reactions"));
    }

    #[tokio::test]
    async fn circuit_breaker_pauses_single_room_with_single_notice() {
        let mut reg = PreBundledRegistry::new();
        reg.register_inline(
            &json!({
                "id": "crasher", "name": "Crasher", "version": "1.0.0", "entry": "index.js",
                "commands": [{"name": "boom", "description": "crash"}]
            })
            .to_string(),
            "export default { commands: { boom() { throw new Error('kaboom'); } } };",
            true,
        )
        .unwrap();

        let (engine, adapter, group1, _) = setup_engine(reg, &[PlatformCapability::SendText]);
        let group2 = RoomKey::new("sim-1", "simulator", "group-2");

        engine
            .handle_event(msg_event(
                &group1,
                RoomKind::Group,
                "admin",
                true,
                "!enable crasher",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group2,
                RoomKind::Group,
                "admin",
                true,
                "!enable crasher",
                None,
            ))
            .await
            .unwrap();

        // Trigger 5 consecutive crashes in group1
        for _ in 0..5 {
            engine
                .handle_event(msg_event(
                    &group1,
                    RoomKind::Group,
                    "bob",
                    false,
                    "!boom",
                    None,
                ))
                .await
                .unwrap();
        }

        let msgs = adapter.messages();
        let breaker_notices: Vec<_> = msgs
            .iter()
            .filter(|m| m.contains("automatically paused"))
            .collect();
        assert_eq!(breaker_notices.len(), 1, "must notify room exactly once");

        // group1 is paused, while group2 is NOT paused!
        let st1 = engine
            .persistence()
            .get_room_plugin(&group1.canonical_id(), "crasher")
            .await
            .unwrap()
            .unwrap();
        let st2 = engine
            .persistence()
            .get_room_plugin(&group2.canonical_id(), "crasher")
            .await
            .unwrap()
            .unwrap();
        assert!(st1.paused_reason.is_some());
        assert!(st2.paused_reason.is_none());

        // Audit trail captured the breaker trip
        let audit = engine
            .persistence()
            .recent_audit(&group1.canonical_id(), 10)
            .await
            .unwrap();
        assert!(audit.iter().any(|e| e.event == "circuit_breaker_tripped"));
    }

    #[tokio::test]
    async fn quoted_reply_session_disable_vs_purge_and_missed_job_recovery() {
        let mut reg = PreBundledRegistry::new();
        reg.register_inline(
            &json!({
                "id": "quiz", "name": "Quiz", "version": "1.0.0", "entry": "index.js",
                "commands": [
                    {"name": "ask", "description": "ask"},
                    {"name": "count", "description": "count"}
                ],
                "requires": { "platform": ["send_text", "reply"], "store": true, "scheduler": true }
            })
            .to_string(),
            r#"export default {
                commands: {
                    ask(ctx) {
                        ctx.store.set("n", (ctx.store.get("n") || 0) + 1);
                        ctx.replyAndBind("Reply with your answer!", {
                            sessionId: "q1",
                            onlyUserId: ctx.sender.id,
                            singleUse: true,
                            ttlSeconds: 300
                        });
                    },
                    count(ctx) {
                        ctx.reply("count=" + (ctx.store.get("n") || 0));
                    }
                },
                onReply(ctx, session, message) {
                    ctx.reply("got:" + session.id + ":" + message.text);
                },
                onSchedule(ctx, job) {
                    ctx.reply("fired:" + job.name);
                }
            };"#,
            true,
        )
        .unwrap();

        let (engine, adapter, group, _) = setup_engine(
            reg,
            &[PlatformCapability::SendText, PlatformCapability::Reply],
        );
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable quiz",
                None,
            ))
            .await
            .unwrap();

        // Ask binds a single-use reply session for alice
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "alice",
                false,
                "!ask",
                None,
            ))
            .await
            .unwrap();
        let prompt_msg_id = adapter.last_msg_id();

        // Bob quoting it is ignored (onlyUserId = alice)
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "wrong user",
                Some(&prompt_msg_id),
            ))
            .await
            .unwrap();
        assert_eq!(
            adapter.messages().last().unwrap(),
            "Reply with your answer!"
        );

        // Alice quoting it triggers onReply and consumes singleUse session
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "alice",
                false,
                "42",
                Some(&prompt_msg_id),
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "got:q1:42");

        // Disable preserves data; re-enable still sees count=1
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!disable quiz",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable quiz",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "alice",
                false,
                "!count",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "count=1");

        // Missed-job recovery: 5m overdue one-shot fires, 2h overdue one-shot drops, overdue cron advances without firing
        let now = Utc::now();
        let room_id = group.canonical_id();
        engine
            .persistence()
            .upsert_job(&ScheduledJob {
                job_id: "j-catchup".into(),
                room_id: room_id.clone(),
                plugin_id: "quiz".into(),
                name: "catchup".into(),
                payload: json!({}),
                schedule: JobSchedule::OneShot {
                    run_at: now - Duration::minutes(5),
                    max_delay_secs: None,
                },
                next_run_at: now - Duration::minutes(5),
                paused: false,
            })
            .await
            .unwrap();
        engine
            .persistence()
            .upsert_job(&ScheduledJob {
                job_id: "j-stale".into(),
                room_id: room_id.clone(),
                plugin_id: "quiz".into(),
                name: "stale".into(),
                payload: json!({}),
                schedule: JobSchedule::OneShot {
                    run_at: now - Duration::hours(3),
                    max_delay_secs: None,
                },
                next_run_at: now - Duration::hours(3),
                paused: false,
            })
            .await
            .unwrap();
        engine
            .persistence()
            .upsert_job(&ScheduledJob {
                job_id: "j-cron".into(),
                room_id: room_id.clone(),
                plugin_id: "quiz".into(),
                name: "daily".into(),
                payload: json!({}),
                schedule: JobSchedule::Cron {
                    expr: "*/10 * * * *".into(),
                },
                next_run_at: now - Duration::hours(5),
                paused: false,
            })
            .await
            .unwrap();

        let fired = engine.recover_missed_jobs(now).await.unwrap();
        assert_eq!(fired, 1);
        assert_eq!(adapter.messages().last().unwrap(), "fired:catchup");

        // Cron advanced to future; both one-shots deleted
        let remaining = engine
            .persistence()
            .list_jobs(&room_id, "quiz")
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].job_id, "j-cron");
        assert!(remaining[0].next_run_at > now);

        // Purge removes everything (re-enabling starts fresh with count=0)
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!purge quiz",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable quiz",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "alice",
                false,
                "!count",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "count=0");
    }

    #[tokio::test]
    async fn semver_major_upgrade_runs_migrate_or_pauses_with_purge_prompt() {
        let tmp = tempfile::tempdir().unwrap();
        let p_dir = tmp.path().join("evolver");
        std::fs::create_dir_all(&p_dir).unwrap();
        std::fs::write(
            p_dir.join("plugin.json"),
            json!({
                "id": "evolver", "name": "Evolver", "version": "1.0.0", "entry": "index.js",
                "commands": [{"name": "ver", "description": "check version"}],
                "requires": { "platform": ["send_text"], "store": true }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            p_dir.join("index.js"),
            r#"export default {
                commands: {
                    ver(ctx) {
                        ctx.store.set("schema", 1);
                        ctx.reply("v1 schema=" + ctx.store.get("schema"));
                    }
                }
            };"#,
        )
        .unwrap();

        let reg = Arc::new(crate::registry::LocalFolderRegistry::new(tmp.path()).unwrap());
        let persistence = Arc::new(MemoryPersistence::new());
        let policy = Arc::new(AllowAllPolicy);
        let mut host_admins = HashSet::new();
        host_admins.insert("host1".into());
        let engine = MalabarEngine::new(
            persistence,
            reg,
            policy,
            EngineConfig {
                host_admins,
                secrets: Some(SecretBox::generate_random()),
            },
        );
        let adapter = Arc::new(MockPlatform::new(
            "sim-1",
            "simulator",
            &[PlatformCapability::SendText],
        ));
        engine.register_adapter(adapter.clone());
        let group = RoomKey::new("sim-1", "simulator", "group-up");

        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable evolver",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "!ver",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "v1 schema=1");

        // Major upgrade 1.0.0 -> 2.0.0 WITH migrate(ctx, fromVersion)
        std::fs::write(
            p_dir.join("plugin.json"),
            json!({
                "id": "evolver", "name": "Evolver", "version": "2.0.0", "entry": "index.js",
                "commands": [{"name": "ver", "description": "check version"}],
                "requires": { "platform": ["send_text"], "store": true }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            p_dir.join("index.js"),
            r#"export default {
                migrate(ctx, fromVersion) {
                    ctx.store.set("migrated_from", fromVersion);
                    ctx.store.set("schema", 2);
                },
                commands: {
                    ver(ctx) {
                        ctx.reply("v2 schema=" + ctx.store.get("schema") + " from=" + ctx.store.get("migrated_from"));
                    }
                }
            };"#,
        )
        .unwrap();

        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "host1",
                false,
                "!host reload",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "!ver",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "v2 schema=2 from=1.0.0");

        // Major upgrade 2.0.0 -> 3.0.0 WITHOUT migrate() -> pauses room with !purge prompt
        std::fs::write(
            p_dir.join("plugin.json"),
            json!({
                "id": "evolver", "name": "Evolver", "version": "3.0.0", "entry": "index.js",
                "commands": [{"name": "ver", "description": "check version"}],
                "requires": { "platform": ["send_text"], "store": true }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            p_dir.join("index.js"),
            "export default { commands: { ver(ctx) { ctx.reply('v3'); } } };",
        )
        .unwrap();

        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "host1",
                false,
                "!host upgrade evolver",
                None,
            ))
            .await
            .unwrap();
        assert!(
            adapter
                .messages()
                .iter()
                .any(|m| m.contains("!purge evolver"))
        );
        let st = engine
            .persistence()
            .get_room_plugin(&group.canonical_id(), "evolver")
            .await
            .unwrap()
            .unwrap();
        assert!(st.paused_reason.is_some());
    }

    #[tokio::test]
    async fn wildcard_http_warning_custom_prefix_and_host_rbac() {
        let mut reg = PreBundledRegistry::new();
        reg.register_inline(
            &json!({
                "id": "web", "name": "Web", "version": "1.0.0", "entry": "index.js",
                "commands": [{"name": "ping", "description": "ping"}],
                "requires": { "platform": ["send_text"], "http": ["*"] }
            })
            .to_string(),
            "export default { commands: { ping(ctx) { ctx.reply('pong:' + ctx.prefix); } } };",
            true,
        )
        .unwrap();

        let (engine, adapter, group, _) = setup_engine(reg, &[PlatformCapability::SendText]);

        // Enabling wildcard HTTP plugin emits clear security warning
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!enable web",
                None,
            ))
            .await
            .unwrap();
        assert!(
            adapter
                .messages()
                .last()
                .unwrap()
                .contains("wildcard HTTP access")
        );

        // Room admin changes prefix to `/`
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "!prefix /",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "/ping",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(adapter.messages().last().unwrap(), "pong:/");

        // Room admin cannot run `/host status`, host admin can
        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "admin",
                true,
                "/host status",
                None,
            ))
            .await
            .unwrap();
        assert!(adapter.messages().last().unwrap().contains("Host Admins"));

        engine
            .handle_event(msg_event(
                &group,
                RoomKind::Group,
                "host1",
                false,
                "/host status",
                None,
            ))
            .await
            .unwrap();
        assert!(adapter.messages().last().unwrap().contains("Host Status"));
    }
}
