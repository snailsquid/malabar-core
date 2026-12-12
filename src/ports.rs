use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::types::{
    ActionReceipt, AuditEntry, DmSecretHandoff, LoadedPlugin, PlatformAction, PlatformCapability,
    PluginListing, ReplySession, RoomKind, RoomPluginState, RoomSettings, SandboxLimits,
    ScheduledJob,
};
use crate::{CoreError, Result};

#[async_trait]
pub trait PlatformAdapter: Send + Sync {
    fn instance_id(&self) -> &str;
    fn platform(&self) -> &str;
    fn capabilities(&self) -> HashSet<PlatformCapability>;
    async fn execute(&self, action: PlatformAction) -> Result<ActionReceipt>;
}

#[async_trait]
pub trait RegistryAdapter: Send + Sync {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginListing>>;
    async fn load(&self, plugin_id: &str) -> Result<LoadedPlugin>;

    async fn install_custom_git(&self, _repo_url: &str, _pinned_sha: &str) -> Result<LoadedPlugin> {
        Err(CoreError::Registry(
            "custom git installs are not supported by this registry".into(),
        ))
    }

    async fn reload(&self) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
pub trait PersistenceAdapter: Send + Sync {
    async fn get_room_settings(&self, room_id: &str) -> Result<RoomSettings>;
    async fn set_room_prefix(&self, room_id: &str, prefix: &str) -> Result<()>;
    async fn set_room_kind(&self, room_id: &str, kind: RoomKind) -> Result<()>;
    async fn set_room_timezone(&self, room_id: &str, timezone: &str) -> Result<()>;

    async fn get_room_plugin(
        &self,
        room_id: &str,
        plugin_id: &str,
    ) -> Result<Option<RoomPluginState>>;
    async fn list_room_plugins(&self, room_id: &str) -> Result<Vec<RoomPluginState>>;
    async fn list_all_room_plugins(&self) -> Result<Vec<RoomPluginState>>;
    async fn upsert_room_plugin(&self, state: &RoomPluginState) -> Result<()>;
    async fn delete_room_plugin(&self, room_id: &str, plugin_id: &str) -> Result<()>;

    async fn list_aliases(&self, room_id: &str) -> Result<Vec<(String, String)>>;
    async fn set_alias(&self, room_id: &str, bare_cmd: &str, target: &str) -> Result<()>;
    async fn delete_alias(&self, room_id: &str, bare_cmd: &str) -> Result<()>;
    async fn delete_aliases_for_plugin(&self, room_id: &str, plugin_id: &str) -> Result<()>;

    async fn get_config(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<Option<Value>>;
    async fn get_all_config(&self, room_id: &str, plugin_id: &str) -> Result<Vec<(String, Value)>>;
    async fn set_config(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        value: Value,
    ) -> Result<()>;
    async fn delete_config(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<()>;

    async fn kv_get(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Value>>;
    async fn kv_set(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        value: Value,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<()>;
    async fn kv_delete(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<()>;
    async fn kv_list_keys(
        &self,
        room_id: &str,
        plugin_id: &str,
        prefix: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>>;
    async fn kv_count(&self, room_id: &str, plugin_id: &str, now: DateTime<Utc>) -> Result<usize>;

    async fn bind_reply_session(&self, session: &ReplySession) -> Result<()>;
    async fn get_reply_session(
        &self,
        room_id: &str,
        message_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ReplySession>>;
    async fn consume_reply_session(
        &self,
        room_id: &str,
        message_id: &str,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ReplySession>>;
    async fn delete_reply_session(&self, room_id: &str, message_id: &str) -> Result<()>;

    async fn upsert_job(&self, job: &ScheduledJob) -> Result<()>;
    async fn list_jobs(&self, room_id: &str, plugin_id: &str) -> Result<Vec<ScheduledJob>>;
    async fn list_room_jobs(&self, room_id: &str) -> Result<Vec<ScheduledJob>>;
    async fn delete_job(&self, room_id: &str, plugin_id: &str, job_id: &str) -> Result<bool>;
    async fn set_jobs_paused(&self, room_id: &str, plugin_id: &str, paused: bool) -> Result<()>;
    async fn due_jobs(&self, now: DateTime<Utc>) -> Result<Vec<ScheduledJob>>;
    async fn claim_due_job(
        &self,
        room_id: &str,
        plugin_id: &str,
        job_id: &str,
        expected_next_run_at: DateTime<Utc>,
        new_next_run_at: Option<DateTime<Utc>>,
    ) -> Result<bool>;
    async fn update_job_next_run(
        &self,
        room_id: &str,
        plugin_id: &str,
        job_id: &str,
        next_run_at: DateTime<Utc>,
    ) -> Result<()>;

    async fn purge_plugin_data(&self, room_id: &str, plugin_id: &str) -> Result<()>;

    async fn create_secret_handoff(&self, handoff: &DmSecretHandoff) -> Result<()>;
    async fn get_secret_handoff(
        &self,
        code: &str,
        user_id: &str,
        adapter_instance_id: &str,
        platform: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DmSecretHandoff>>;
    async fn consume_secret_handoff(
        &self,
        code: &str,
        user_id: &str,
        adapter_instance_id: &str,
        platform: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DmSecretHandoff>>;

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()>;
    async fn recent_audit(&self, room_id: &str, limit: usize) -> Result<Vec<AuditEntry>>;

    async fn prune_expired(&self, now: DateTime<Utc>, max_audit_per_room: usize) -> Result<()>;
}

#[async_trait]
pub trait PolicyAdapter: Send + Sync {
    async fn allow_enable_plugin(
        &self,
        _room_id: &str,
        _plugin: &LoadedPlugin,
        _current_enabled_count: usize,
    ) -> Result<()> {
        Ok(())
    }

    async fn allow_custom_git_install(&self, _actor_user_id: &str, _repo_url: &str) -> Result<()> {
        Ok(())
    }

    async fn allow_http_wildcard(&self, _room_id: &str, _plugin_id: &str) -> Result<()> {
        Ok(())
    }

    async fn allow_store_write(
        &self,
        _room_id: &str,
        _plugin_id: &str,
        _current_keys: usize,
        _value_bytes: usize,
    ) -> Result<()> {
        Ok(())
    }

    async fn allow_schedule_job(
        &self,
        _room_id: &str,
        _plugin_id: &str,
        _current_jobs: usize,
    ) -> Result<()> {
        Ok(())
    }

    async fn allow_host_command(&self, _actor_user_id: &str, _subcommand: &str) -> Result<()> {
        Ok(())
    }

    fn sandbox_limits(&self, _room_id: &str, _plugin_id: &str) -> SandboxLimits {
        SandboxLimits::default()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllPolicy;

#[async_trait]
impl PolicyAdapter for AllowAllPolicy {}
