use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::ports::PersistenceAdapter;
use crate::types::{
    AuditEntry, DmSecretHandoff, ReplySession, RoomPluginState, RoomSettings, ScheduledJob,
};
use crate::{CoreError, Result};

type ScopedKey = (String, String, String);
type KvEntry = (Value, Option<DateTime<Utc>>);

#[derive(Debug, Default)]
struct MemoryState {
    room_settings: HashMap<String, RoomSettings>,
    /// (room_id, plugin_id) -> state
    room_plugins: HashMap<(String, String), RoomPluginState>,
    /// (room_id, bare_cmd) -> "plugin:cmd"
    aliases: HashMap<(String, String), String>,
    /// (room_id, plugin_id, key) -> value
    config: HashMap<ScopedKey, Value>,
    /// (room_id, plugin_id, key) -> (value, expires_at)
    kv: HashMap<ScopedKey, KvEntry>,
    /// (room_id, message_id) -> session
    reply_sessions: HashMap<(String, String), ReplySession>,
    /// (room_id, plugin_id, job_id) -> job
    jobs: HashMap<(String, String, String), ScheduledJob>,
    /// code -> handoff
    handoffs: HashMap<String, DmSecretHandoff>,
    /// audit entries in append order
    audit: Vec<AuditEntry>,
}

/// In-memory `PersistenceAdapter` for unit tests and ephemeral runs.
#[derive(Debug, Default)]
pub struct MemoryPersistence {
    state: RwLock<MemoryState>,
}

impl MemoryPersistence {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_state(&self) -> Result<std::sync::RwLockReadGuard<'_, MemoryState>> {
        self.state
            .read()
            .map_err(|e| CoreError::Persistence(format!("lock poisoned: {e}")))
    }

    fn write_state(&self) -> Result<std::sync::RwLockWriteGuard<'_, MemoryState>> {
        self.state
            .write()
            .map_err(|e| CoreError::Persistence(format!("lock poisoned: {e}")))
    }
}

#[async_trait]
impl PersistenceAdapter for MemoryPersistence {
    async fn get_room_settings(&self, room_id: &str) -> Result<RoomSettings> {
        let s = self.read_state()?;
        Ok(s.room_settings.get(room_id).cloned().unwrap_or_default())
    }

    async fn set_room_prefix(&self, room_id: &str, prefix: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.room_settings
            .entry(room_id.to_string())
            .or_default()
            .prefix = prefix.to_string();
        Ok(())
    }

    async fn get_room_plugin(
        &self,
        room_id: &str,
        plugin_id: &str,
    ) -> Result<Option<RoomPluginState>> {
        let s = self.read_state()?;
        Ok(s.room_plugins
            .get(&(room_id.to_string(), plugin_id.to_string()))
            .cloned())
    }

    async fn list_room_plugins(&self, room_id: &str) -> Result<Vec<RoomPluginState>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s
            .room_plugins
            .values()
            .filter(|p| p.room_id == room_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.enabled_at
                .cmp(&b.enabled_at)
                .then_with(|| a.plugin_id.cmp(&b.plugin_id))
        });
        Ok(out)
    }

    async fn list_all_room_plugins(&self) -> Result<Vec<RoomPluginState>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s.room_plugins.values().cloned().collect();
        out.sort_by(|a, b| {
            a.room_id
                .cmp(&b.room_id)
                .then_with(|| a.enabled_at.cmp(&b.enabled_at))
                .then_with(|| a.plugin_id.cmp(&b.plugin_id))
        });
        Ok(out)
    }

    async fn upsert_room_plugin(&self, state: &RoomPluginState) -> Result<()> {
        let mut s = self.write_state()?;
        s.room_plugins.insert(
            (state.room_id.clone(), state.plugin_id.clone()),
            state.clone(),
        );
        Ok(())
    }

    async fn delete_room_plugin(&self, room_id: &str, plugin_id: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.room_plugins
            .remove(&(room_id.to_string(), plugin_id.to_string()));
        Ok(())
    }

    async fn list_aliases(&self, room_id: &str) -> Result<Vec<(String, String)>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s
            .aliases
            .iter()
            .filter(|((r, _), _)| r == room_id)
            .map(|((_, bare), target)| (bare.clone(), target.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    async fn set_alias(&self, room_id: &str, bare_cmd: &str, target: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.aliases.insert(
            (room_id.to_string(), bare_cmd.to_string()),
            target.to_string(),
        );
        Ok(())
    }

    async fn delete_alias(&self, room_id: &str, bare_cmd: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.aliases
            .remove(&(room_id.to_string(), bare_cmd.to_string()));
        Ok(())
    }

    async fn delete_aliases_for_plugin(&self, room_id: &str, plugin_id: &str) -> Result<()> {
        let mut s = self.write_state()?;
        let prefix = format!("{plugin_id}:");
        s.aliases
            .retain(|(r, _), target| !(r == room_id && target.starts_with(&prefix)));
        Ok(())
    }

    async fn get_config(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<Option<Value>> {
        let s = self.read_state()?;
        Ok(s.config
            .get(&(room_id.to_string(), plugin_id.to_string(), key.to_string()))
            .cloned())
    }

    async fn get_all_config(&self, room_id: &str, plugin_id: &str) -> Result<Vec<(String, Value)>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s
            .config
            .iter()
            .filter(|((r, p, _), _)| r == room_id && p == plugin_id)
            .map(|((_, _, k), v)| (k.clone(), v.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    async fn set_config(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        value: Value,
    ) -> Result<()> {
        let mut s = self.write_state()?;
        s.config.insert(
            (room_id.to_string(), plugin_id.to_string(), key.to_string()),
            value,
        );
        Ok(())
    }

    async fn delete_config(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.config
            .remove(&(room_id.to_string(), plugin_id.to_string(), key.to_string()));
        Ok(())
    }

    async fn kv_get(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Value>> {
        let mut s = self.write_state()?;
        let map_key = (room_id.to_string(), plugin_id.to_string(), key.to_string());
        let expired =
            s.kv.get(&map_key)
                .is_some_and(|(_, exp)| exp.is_some_and(|t| t <= now));
        if expired {
            s.kv.remove(&map_key);
            return Ok(None);
        }
        Ok(s.kv.get(&map_key).map(|(v, _)| v.clone()))
    }

    async fn kv_set(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        value: Value,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let mut s = self.write_state()?;
        s.kv.insert(
            (room_id.to_string(), plugin_id.to_string(), key.to_string()),
            (value, expires_at),
        );
        Ok(())
    }

    async fn kv_delete(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.kv.remove(&(room_id.to_string(), plugin_id.to_string(), key.to_string()));
        Ok(())
    }

    async fn kv_list_keys(
        &self,
        room_id: &str,
        plugin_id: &str,
        prefix: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>> {
        let s = self.read_state()?;
        let mut keys: Vec<String> =
            s.kv.iter()
                .filter(|((r, p, k), (_, exp))| {
                    r == room_id
                        && p == plugin_id
                        && exp.is_none_or(|t| t > now)
                        && prefix.is_none_or(|pref| k.starts_with(pref))
                })
                .map(|((_, _, k), _)| k.clone())
                .collect();
        keys.sort();
        Ok(keys)
    }

    async fn kv_count(&self, room_id: &str, plugin_id: &str, now: DateTime<Utc>) -> Result<usize> {
        let s = self.read_state()?;
        Ok(s.kv
            .iter()
            .filter(|((r, p, _), (_, exp))| {
                r == room_id && p == plugin_id && exp.is_none_or(|t| t > now)
            })
            .count())
    }

    async fn bind_reply_session(&self, session: &ReplySession) -> Result<()> {
        let mut s = self.write_state()?;
        s.reply_sessions.insert(
            (session.room_id.clone(), session.message_id.clone()),
            session.clone(),
        );
        Ok(())
    }

    async fn get_reply_session(
        &self,
        room_id: &str,
        message_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ReplySession>> {
        let mut s = self.write_state()?;
        let key = (room_id.to_string(), message_id.to_string());
        let expired = s
            .reply_sessions
            .get(&key)
            .is_some_and(|sess| sess.expires_at <= now);
        if expired {
            s.reply_sessions.remove(&key);
            return Ok(None);
        }
        Ok(s.reply_sessions.get(&key).cloned())
    }

    async fn delete_reply_session(&self, room_id: &str, message_id: &str) -> Result<()> {
        let mut s = self.write_state()?;
        s.reply_sessions
            .remove(&(room_id.to_string(), message_id.to_string()));
        Ok(())
    }

    async fn upsert_job(&self, job: &ScheduledJob) -> Result<()> {
        let mut s = self.write_state()?;
        s.jobs.insert(
            (
                job.room_id.clone(),
                job.plugin_id.clone(),
                job.job_id.clone(),
            ),
            job.clone(),
        );
        Ok(())
    }

    async fn list_jobs(&self, room_id: &str, plugin_id: &str) -> Result<Vec<ScheduledJob>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s
            .jobs
            .values()
            .filter(|j| j.room_id == room_id && j.plugin_id == plugin_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.next_run_at
                .cmp(&b.next_run_at)
                .then_with(|| a.job_id.cmp(&b.job_id))
        });
        Ok(out)
    }

    async fn delete_job(&self, room_id: &str, plugin_id: &str, job_id: &str) -> Result<bool> {
        let mut s = self.write_state()?;
        Ok(s.jobs
            .remove(&(
                room_id.to_string(),
                plugin_id.to_string(),
                job_id.to_string(),
            ))
            .is_some())
    }

    async fn set_jobs_paused(&self, room_id: &str, plugin_id: &str, paused: bool) -> Result<()> {
        let mut s = self.write_state()?;
        for job in s.jobs.values_mut() {
            if job.room_id == room_id && job.plugin_id == plugin_id {
                job.paused = paused;
            }
        }
        Ok(())
    }

    async fn due_jobs(&self, now: DateTime<Utc>) -> Result<Vec<ScheduledJob>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s
            .jobs
            .values()
            .filter(|j| !j.paused && j.next_run_at <= now)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.next_run_at
                .cmp(&b.next_run_at)
                .then_with(|| a.job_id.cmp(&b.job_id))
        });
        Ok(out)
    }

    async fn update_job_next_run(
        &self,
        room_id: &str,
        plugin_id: &str,
        job_id: &str,
        next_run_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut s = self.write_state()?;
        if let Some(job) = s.jobs.get_mut(&(
            room_id.to_string(),
            plugin_id.to_string(),
            job_id.to_string(),
        )) {
            job.next_run_at = next_run_at;
        }
        Ok(())
    }

    async fn purge_plugin_data(&self, room_id: &str, plugin_id: &str) -> Result<()> {
        let mut s = self.write_state()?;
        let prefix = format!("{plugin_id}:");
        s.room_plugins
            .remove(&(room_id.to_string(), plugin_id.to_string()));
        s.aliases
            .retain(|(r, _), target| !(r == room_id && target.starts_with(&prefix)));
        s.config
            .retain(|(r, p, _), _| !(r == room_id && p == plugin_id));
        s.kv.retain(|(r, p, _), _| !(r == room_id && p == plugin_id));
        s.reply_sessions
            .retain(|(r, _), sess| !(r == room_id && sess.plugin_id == plugin_id));
        s.jobs
            .retain(|(r, p, _), _| !(r == room_id && p == plugin_id));
        Ok(())
    }

    async fn create_secret_handoff(&self, handoff: &DmSecretHandoff) -> Result<()> {
        let mut s = self.write_state()?;
        s.handoffs.insert(handoff.code.clone(), handoff.clone());
        Ok(())
    }

    async fn consume_secret_handoff(
        &self,
        code: &str,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DmSecretHandoff>> {
        let mut s = self.write_state()?;
        let Some(existing) = s.handoffs.get(code) else {
            return Ok(None);
        };
        if existing.expires_at <= now {
            s.handoffs.remove(code);
            return Ok(None);
        }
        if existing.user_id != user_id {
            return Ok(None);
        }
        Ok(s.handoffs.remove(code))
    }

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()> {
        let mut s = self.write_state()?;
        s.audit.push(entry.clone());
        Ok(())
    }

    async fn recent_audit(&self, room_id: &str, limit: usize) -> Result<Vec<AuditEntry>> {
        let s = self.read_state()?;
        let mut out: Vec<_> = s
            .audit
            .iter()
            .rev()
            .filter(|e| e.room_id == room_id)
            .take(limit)
            .cloned()
            .collect();
        out.truncate(limit);
        Ok(out)
    }
}
