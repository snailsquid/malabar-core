use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use semver::Version;
use serde_json::Value;

use crate::ports::PersistenceAdapter;
use crate::types::{
    AuditEntry, DmSecretHandoff, JobSchedule, ReplySession, RoomKind, RoomPluginState,
    RoomSettings, ScheduledJob,
};
use crate::{CoreError, Result};

const SCHEMA_VERSION: i64 = 3;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS room_settings (
    room_id   TEXT PRIMARY KEY,
    prefix    TEXT NOT NULL,
    room_kind TEXT,
    timezone  TEXT NOT NULL DEFAULT 'UTC'
);

CREATE TABLE IF NOT EXISTS room_plugins (
    room_id           TEXT NOT NULL,
    plugin_id         TEXT NOT NULL,
    enabled           INTEGER NOT NULL,
    paused_reason     TEXT,
    installed_version TEXT NOT NULL,
    enabled_at_ms     INTEGER NOT NULL,
    PRIMARY KEY (room_id, plugin_id)
);

CREATE TABLE IF NOT EXISTS room_aliases (
    room_id  TEXT NOT NULL,
    bare_cmd TEXT NOT NULL,
    target   TEXT NOT NULL,
    PRIMARY KEY (room_id, bare_cmd)
);

CREATE TABLE IF NOT EXISTS plugin_config (
    room_id    TEXT NOT NULL,
    plugin_id  TEXT NOT NULL,
    key        TEXT NOT NULL,
    value_json TEXT NOT NULL,
    PRIMARY KEY (room_id, plugin_id, key)
);

CREATE TABLE IF NOT EXISTS plugin_kv (
    room_id       TEXT NOT NULL,
    plugin_id     TEXT NOT NULL,
    key           TEXT NOT NULL,
    value_json    TEXT NOT NULL,
    expires_at_ms INTEGER,
    PRIMARY KEY (room_id, plugin_id, key)
);
CREATE INDEX IF NOT EXISTS idx_plugin_kv_expiry ON plugin_kv (expires_at_ms);

CREATE TABLE IF NOT EXISTS reply_sessions (
    room_id       TEXT NOT NULL,
    message_id    TEXT NOT NULL,
    plugin_id     TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    only_user_id  TEXT,
    single_use    INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (room_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_reply_sessions_plugin ON reply_sessions (room_id, plugin_id);
CREATE INDEX IF NOT EXISTS idx_reply_sessions_expiry ON reply_sessions (expires_at_ms);

CREATE TABLE IF NOT EXISTS scheduled_jobs (
    room_id       TEXT NOT NULL,
    plugin_id     TEXT NOT NULL,
    job_id        TEXT NOT NULL,
    name          TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    schedule_json TEXT NOT NULL,
    next_run_at_ms INTEGER NOT NULL,
    paused        INTEGER NOT NULL,
    PRIMARY KEY (room_id, plugin_id, job_id)
);
CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_due ON scheduled_jobs (paused, next_run_at_ms);

CREATE TABLE IF NOT EXISTS secret_handoffs (
    code                TEXT PRIMARY KEY,
    room_id             TEXT NOT NULL,
    plugin_id           TEXT NOT NULL,
    config_key          TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    adapter_instance_id TEXT NOT NULL,
    platform            TEXT NOT NULL,
    expires_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_secret_handoffs_room_plugin ON secret_handoffs (room_id, plugin_id);
CREATE INDEX IF NOT EXISTS idx_secret_handoffs_expiry ON secret_handoffs (expires_at_ms);

CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id       TEXT NOT NULL,
    plugin_id     TEXT,
    level         TEXT NOT NULL,
    event         TEXT NOT NULL,
    detail        TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_room ON audit_log (room_id, id DESC);
"#;

#[derive(Clone)]
pub struct SqlitePersistence {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SqlitePersistence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlitePersistence").finish_non_exhaustive()
    }
}

impl SqlitePersistence {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref).map_err(db_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600));
        }
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(db_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(db_err)?;
        let current_version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(db_err)?;
        if current_version < SCHEMA_VERSION {
            let existing_cols: Vec<String> = conn
                .prepare("PRAGMA table_info(room_settings)")
                .map_err(db_err)?
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(db_err)?
                .filter_map(std::result::Result::ok)
                .collect();
            if !existing_cols.iter().any(|col| col == "room_kind") {
                conn.execute("ALTER TABLE room_settings ADD COLUMN room_kind TEXT", [])
                    .map_err(db_err)?;
            }
            if !existing_cols.iter().any(|col| col == "timezone") {
                conn.execute(
                    "ALTER TABLE room_settings ADD COLUMN timezone TEXT NOT NULL DEFAULT 'UTC'",
                    [],
                )
                .map_err(db_err)?;
            }
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(db_err)?;
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn run<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|e| CoreError::Persistence(format!("sqlite mutex poisoned: {e}")))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| CoreError::Persistence(format!("sqlite worker join error: {e}")))?
    }
}

fn db_err(e: rusqlite::Error) -> CoreError {
    CoreError::Persistence(e.to_string())
}

fn dt_to_ms(dt: DateTime<Utc>) -> i64 {
    dt.timestamp_millis()
}

fn ms_to_dt(ms: i64) -> Result<DateTime<Utc>> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .ok_or_else(|| CoreError::Persistence(format!("invalid timestamp ms: {ms}")))
}

fn parse_json(raw: &str) -> Result<Value> {
    serde_json::from_str(raw)
        .map_err(|e| CoreError::Persistence(format!("corrupt JSON in sqlite: {e}")))
}

fn to_json(val: &Value) -> Result<String> {
    serde_json::to_string(val)
        .map_err(|e| CoreError::Persistence(format!("failed to serialize JSON: {e}")))
}

fn encode_room_kind(kind: RoomKind) -> &'static str {
    match kind {
        RoomKind::Group => "group",
        RoomKind::Dm => "dm",
    }
}

fn decode_room_kind(raw: &str) -> Option<RoomKind> {
    match raw {
        "group" => Some(RoomKind::Group),
        "dm" => Some(RoomKind::Dm),
        _ => None,
    }
}

fn row_to_plugin_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<RoomPluginState> {
    let version_str: String = row.get(4)?;
    let enabled_at_ms: i64 = row.get(5)?;
    let installed_version = Version::parse(&version_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let enabled_at = Utc
        .timestamp_millis_opt(enabled_at_ms)
        .single()
        .ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Integer,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid enabled_at_ms",
                )),
            )
        })?;
    Ok(RoomPluginState {
        room_id: row.get(0)?,
        plugin_id: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        paused_reason: row.get(3)?,
        installed_version,
        enabled_at,
    })
}

fn row_to_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScheduledJob> {
    let payload_str: String = row.get(4)?;
    let schedule_str: String = row.get(5)?;
    let next_run_ms: i64 = row.get(6)?;
    let payload: Value = serde_json::from_str(&payload_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let schedule: JobSchedule = serde_json::from_str(&schedule_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let next_run_at = Utc
        .timestamp_millis_opt(next_run_ms)
        .single()
        .ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid next_run_at_ms",
                )),
            )
        })?;
    Ok(ScheduledJob {
        room_id: row.get(0)?,
        plugin_id: row.get(1)?,
        job_id: row.get(2)?,
        name: row.get(3)?,
        payload,
        schedule,
        next_run_at,
        paused: row.get::<_, i64>(7)? != 0,
    })
}

#[async_trait]
impl PersistenceAdapter for SqlitePersistence {
    async fn get_room_settings(&self, room_id: &str) -> Result<RoomSettings> {
        let room_id = room_id.to_string();
        self.run(move |conn| {
            let row: Option<(String, Option<String>, String)> = conn
                .query_row(
                    "SELECT prefix, room_kind, timezone FROM room_settings WHERE room_id = ?1",
                    params![room_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(db_err)?;
            Ok(match row {
                Some((prefix, kind_raw, timezone)) => RoomSettings {
                    prefix,
                    room_kind: kind_raw.as_deref().and_then(decode_room_kind),
                    timezone,
                },
                None => RoomSettings::default(),
            })
        })
        .await
    }

    async fn set_room_prefix(&self, room_id: &str, prefix: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let prefix = prefix.to_string();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO room_settings (room_id, prefix) VALUES (?1, ?2)
                 ON CONFLICT(room_id) DO UPDATE SET prefix = excluded.prefix",
                params![room_id, prefix],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn set_room_kind(&self, room_id: &str, kind: RoomKind) -> Result<()> {
        let room_id = room_id.to_string();
        let kind_str = encode_room_kind(kind).to_string();
        let default_prefix = RoomSettings::default().prefix;
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO room_settings (room_id, prefix, room_kind) VALUES (?1, ?2, ?3)
                 ON CONFLICT(room_id) DO UPDATE SET room_kind = excluded.room_kind",
                params![room_id, default_prefix, kind_str],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn set_room_timezone(&self, room_id: &str, timezone: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let timezone = timezone.to_string();
        let default_prefix = RoomSettings::default().prefix;
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO room_settings (room_id, prefix, timezone) VALUES (?1, ?2, ?3)
                 ON CONFLICT(room_id) DO UPDATE SET timezone = excluded.timezone",
                params![room_id, default_prefix, timezone],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn get_room_plugin(
        &self,
        room_id: &str,
        plugin_id: &str,
    ) -> Result<Option<RoomPluginState>> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        self.run(move |conn| {
            conn.query_row(
                "SELECT room_id, plugin_id, enabled, paused_reason, installed_version, enabled_at_ms
                 FROM room_plugins WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
                row_to_plugin_state,
            )
            .optional()
            .map_err(db_err)
        })
        .await
    }

    async fn list_room_plugins(&self, room_id: &str) -> Result<Vec<RoomPluginState>> {
        let room_id = room_id.to_string();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT room_id, plugin_id, enabled, paused_reason, installed_version, enabled_at_ms
                     FROM room_plugins WHERE room_id = ?1
                     ORDER BY enabled_at_ms ASC, plugin_id ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id], row_to_plugin_state)
                .map_err(db_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)
        })
        .await
    }

    async fn list_all_room_plugins(&self) -> Result<Vec<RoomPluginState>> {
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT room_id, plugin_id, enabled, paused_reason, installed_version, enabled_at_ms
                     FROM room_plugins
                     ORDER BY room_id ASC, enabled_at_ms ASC, plugin_id ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], row_to_plugin_state)
                .map_err(db_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)
        })
        .await
    }

    async fn upsert_room_plugin(&self, state: &RoomPluginState) -> Result<()> {
        let state = state.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO room_plugins
                    (room_id, plugin_id, enabled, paused_reason, installed_version, enabled_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(room_id, plugin_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    paused_reason = excluded.paused_reason,
                    installed_version = excluded.installed_version,
                    enabled_at_ms = excluded.enabled_at_ms",
                params![
                    state.room_id,
                    state.plugin_id,
                    i64::from(state.enabled),
                    state.paused_reason,
                    state.installed_version.to_string(),
                    dt_to_ms(state.enabled_at),
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_room_plugin(&self, room_id: &str, plugin_id: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM room_plugins WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn list_aliases(&self, room_id: &str) -> Result<Vec<(String, String)>> {
        let room_id = room_id.to_string();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT bare_cmd, target FROM room_aliases
                     WHERE room_id = ?1 ORDER BY bare_cmd ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)
        })
        .await
    }

    async fn set_alias(&self, room_id: &str, bare_cmd: &str, target: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let bare_cmd = bare_cmd.to_string();
        let target = target.to_string();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO room_aliases (room_id, bare_cmd, target) VALUES (?1, ?2, ?3)
                 ON CONFLICT(room_id, bare_cmd) DO UPDATE SET target = excluded.target",
                params![room_id, bare_cmd, target],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_alias(&self, room_id: &str, bare_cmd: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let bare_cmd = bare_cmd.to_string();
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM room_aliases WHERE room_id = ?1 AND bare_cmd = ?2",
                params![room_id, bare_cmd],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_aliases_for_plugin(&self, room_id: &str, plugin_id: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let prefix = format!("{plugin_id}:");
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM room_aliases
                 WHERE room_id = ?1 AND substr(target, 1, length(?2)) = ?2",
                params![room_id, prefix],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn get_config(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<Option<Value>> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let key = key.to_string();
        self.run(move |conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT value_json FROM plugin_config
                     WHERE room_id = ?1 AND plugin_id = ?2 AND key = ?3",
                    params![room_id, plugin_id, key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            raw.as_deref().map(parse_json).transpose()
        })
        .await
    }

    async fn get_all_config(&self, room_id: &str, plugin_id: &str) -> Result<Vec<(String, Value)>> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT key, value_json FROM plugin_config
                     WHERE room_id = ?1 AND plugin_id = ?2 ORDER BY key ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id, plugin_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in rows {
                let (k, raw) = row.map_err(db_err)?;
                out.push((k, parse_json(&raw)?));
            }
            Ok(out)
        })
        .await
    }

    async fn set_config(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        value: Value,
    ) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let key = key.to_string();
        let raw = to_json(&value)?;
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO plugin_config (room_id, plugin_id, key, value_json)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(room_id, plugin_id, key) DO UPDATE SET value_json = excluded.value_json",
                params![room_id, plugin_id, key, raw],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn delete_config(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let key = key.to_string();
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM plugin_config WHERE room_id = ?1 AND plugin_id = ?2 AND key = ?3",
                params![room_id, plugin_id, key],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn kv_get(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Value>> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let key = key.to_string();
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let row: Option<(String, Option<i64>)> = conn
                .query_row(
                    "SELECT value_json, expires_at_ms FROM plugin_kv
                     WHERE room_id = ?1 AND plugin_id = ?2 AND key = ?3",
                    params![room_id, plugin_id, key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(db_err)?;
            match row {
                None => Ok(None),
                Some((_, Some(exp))) if exp <= now_ms => {
                    conn.execute(
                        "DELETE FROM plugin_kv WHERE room_id = ?1 AND plugin_id = ?2 AND key = ?3",
                        params![room_id, plugin_id, key],
                    )
                    .map_err(db_err)?;
                    Ok(None)
                }
                Some((raw, _)) => Ok(Some(parse_json(&raw)?)),
            }
        })
        .await
    }

    async fn kv_set(
        &self,
        room_id: &str,
        plugin_id: &str,
        key: &str,
        value: Value,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let key = key.to_string();
        let raw = to_json(&value)?;
        let exp_ms = expires_at.map(dt_to_ms);
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO plugin_kv (room_id, plugin_id, key, value_json, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(room_id, plugin_id, key) DO UPDATE SET
                    value_json = excluded.value_json,
                    expires_at_ms = excluded.expires_at_ms",
                params![room_id, plugin_id, key, raw, exp_ms],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn kv_delete(&self, room_id: &str, plugin_id: &str, key: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let key = key.to_string();
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM plugin_kv WHERE room_id = ?1 AND plugin_id = ?2 AND key = ?3",
                params![room_id, plugin_id, key],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn kv_list_keys(
        &self,
        room_id: &str,
        plugin_id: &str,
        prefix: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let prefix = prefix.map(ToString::to_string);
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT key FROM plugin_kv
                     WHERE room_id = ?1 AND plugin_id = ?2
                       AND (expires_at_ms IS NULL OR expires_at_ms > ?3)
                     ORDER BY key ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id, plugin_id, now_ms], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(db_err)?;
            let mut keys = Vec::new();
            for row in rows {
                let k = row.map_err(db_err)?;
                if prefix.as_deref().is_none_or(|p| k.starts_with(p)) {
                    keys.push(k);
                }
            }
            Ok(keys)
        })
        .await
    }

    async fn kv_count(&self, room_id: &str, plugin_id: &str, now: DateTime<Utc>) -> Result<usize> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM plugin_kv
                     WHERE room_id = ?1 AND plugin_id = ?2
                       AND (expires_at_ms IS NULL OR expires_at_ms > ?3)",
                    params![room_id, plugin_id, now_ms],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            Ok(usize::try_from(count).unwrap_or(0))
        })
        .await
    }

    async fn bind_reply_session(&self, session: &ReplySession) -> Result<()> {
        let session = session.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO reply_sessions
                    (room_id, message_id, plugin_id, session_id, only_user_id, single_use, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(room_id, message_id) DO UPDATE SET
                    plugin_id = excluded.plugin_id,
                    session_id = excluded.session_id,
                    only_user_id = excluded.only_user_id,
                    single_use = excluded.single_use,
                    expires_at_ms = excluded.expires_at_ms",
                params![
                    session.room_id,
                    session.message_id,
                    session.plugin_id,
                    session.session_id,
                    session.only_user_id,
                    i64::from(session.single_use),
                    dt_to_ms(session.expires_at),
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn get_reply_session(
        &self,
        room_id: &str,
        message_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ReplySession>> {
        let room_id = room_id.to_string();
        let message_id = message_id.to_string();
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let row = conn
                .query_row(
                    "SELECT room_id, message_id, plugin_id, session_id, only_user_id, single_use, expires_at_ms
                     FROM reply_sessions WHERE room_id = ?1 AND message_id = ?2",
                    params![room_id, message_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, i64>(5)? != 0,
                            r.get::<_, i64>(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;

            match row {
                None => Ok(None),
                Some((r_id, m_id, _, _, _, _, exp_ms)) if exp_ms <= now_ms => {
                    conn.execute(
                        "DELETE FROM reply_sessions WHERE room_id = ?1 AND message_id = ?2",
                        params![r_id, m_id],
                    )
                    .map_err(db_err)?;
                    Ok(None)
                }
                Some((r_id, m_id, plugin_id, session_id, only_user_id, single_use, exp_ms)) => {
                    Ok(Some(ReplySession {
                        message_id: m_id,
                        room_id: r_id,
                        plugin_id,
                        session_id,
                        only_user_id,
                        single_use,
                        expires_at: ms_to_dt(exp_ms)?,
                    }))
                }
            }
        })
        .await
    }

    async fn consume_reply_session(
        &self,
        room_id: &str,
        message_id: &str,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ReplySession>> {
        let room_id = room_id.to_string();
        let message_id = message_id.to_string();
        let user_id = user_id.to_string();
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let row = tx
                .query_row(
                    "SELECT room_id, message_id, plugin_id, session_id, only_user_id, single_use, expires_at_ms
                     FROM reply_sessions WHERE room_id = ?1 AND message_id = ?2",
                    params![room_id, message_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, i64>(5)? != 0,
                            r.get::<_, i64>(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;

            let result = match row {
                None => None,
                Some((r_id, m_id, _, _, _, _, exp_ms)) if exp_ms <= now_ms => {
                    tx.execute(
                        "DELETE FROM reply_sessions WHERE room_id = ?1 AND message_id = ?2",
                        params![r_id, m_id],
                    )
                    .map_err(db_err)?;
                    None
                }
                Some((_, _, _, _, Some(ref only_u), _, _)) if only_u != &user_id => None,
                Some((r_id, m_id, plugin_id, session_id, only_user_id, single_use, exp_ms)) => {
                    if single_use {
                        tx.execute(
                            "DELETE FROM reply_sessions WHERE room_id = ?1 AND message_id = ?2",
                            params![r_id, m_id],
                        )
                        .map_err(db_err)?;
                    }
                    Some(ReplySession {
                        message_id: m_id,
                        room_id: r_id,
                        plugin_id,
                        session_id,
                        only_user_id,
                        single_use,
                        expires_at: ms_to_dt(exp_ms)?,
                    })
                }
            };
            tx.commit().map_err(db_err)?;
            Ok(result)
        })
        .await
    }

    async fn delete_reply_session(&self, room_id: &str, message_id: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let message_id = message_id.to_string();
        self.run(move |conn| {
            conn.execute(
                "DELETE FROM reply_sessions WHERE room_id = ?1 AND message_id = ?2",
                params![room_id, message_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn upsert_job(&self, job: &ScheduledJob) -> Result<()> {
        let job = job.clone();
        let payload_json = to_json(&job.payload)?;
        let schedule_json = serde_json::to_string(&job.schedule)
            .map_err(|e| CoreError::Persistence(format!("serialize job schedule: {e}")))?;
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO scheduled_jobs
                    (room_id, plugin_id, job_id, name, payload_json, schedule_json, next_run_at_ms, paused)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(room_id, plugin_id, job_id) DO UPDATE SET
                    name = excluded.name,
                    payload_json = excluded.payload_json,
                    schedule_json = excluded.schedule_json,
                    next_run_at_ms = excluded.next_run_at_ms,
                    paused = excluded.paused",
                params![
                    job.room_id,
                    job.plugin_id,
                    job.job_id,
                    job.name,
                    payload_json,
                    schedule_json,
                    dt_to_ms(job.next_run_at),
                    i64::from(job.paused),
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn list_jobs(&self, room_id: &str, plugin_id: &str) -> Result<Vec<ScheduledJob>> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT room_id, plugin_id, job_id, name, payload_json, schedule_json, next_run_at_ms, paused
                     FROM scheduled_jobs
                     WHERE room_id = ?1 AND plugin_id = ?2
                     ORDER BY next_run_at_ms ASC, job_id ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id, plugin_id], row_to_job)
                .map_err(db_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)
        })
        .await
    }

    async fn list_room_jobs(&self, room_id: &str) -> Result<Vec<ScheduledJob>> {
        let room_id = room_id.to_string();
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT room_id, plugin_id, job_id, name, payload_json, schedule_json, next_run_at_ms, paused
                     FROM scheduled_jobs
                     WHERE room_id = ?1
                     ORDER BY next_run_at_ms ASC, job_id ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id], row_to_job)
                .map_err(db_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)
        })
        .await
    }

    async fn delete_job(&self, room_id: &str, plugin_id: &str, job_id: &str) -> Result<bool> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let job_id = job_id.to_string();
        self.run(move |conn| {
            let rows = conn
                .execute(
                    "DELETE FROM scheduled_jobs WHERE room_id = ?1 AND plugin_id = ?2 AND job_id = ?3",
                    params![room_id, plugin_id, job_id],
                )
                .map_err(db_err)?;
            Ok(rows > 0)
        })
        .await
    }

    async fn set_jobs_paused(&self, room_id: &str, plugin_id: &str, paused: bool) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        self.run(move |conn| {
            conn.execute(
                "UPDATE scheduled_jobs SET paused = ?1 WHERE room_id = ?2 AND plugin_id = ?3",
                params![i64::from(paused), room_id, plugin_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn due_jobs(&self, now: DateTime<Utc>) -> Result<Vec<ScheduledJob>> {
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT room_id, plugin_id, job_id, name, payload_json, schedule_json, next_run_at_ms, paused
                     FROM scheduled_jobs
                     WHERE paused = 0 AND next_run_at_ms <= ?1
                     ORDER BY next_run_at_ms ASC, job_id ASC",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![now_ms], row_to_job).map_err(db_err)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_err)
        })
        .await
    }

    async fn claim_due_job(
        &self,
        room_id: &str,
        plugin_id: &str,
        job_id: &str,
        expected_next_run_at: DateTime<Utc>,
        new_next_run_at: Option<DateTime<Utc>>,
    ) -> Result<bool> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let job_id = job_id.to_string();
        let expected_ms = dt_to_ms(expected_next_run_at);
        let new_ms = new_next_run_at.map(dt_to_ms);
        self.run(move |conn| {
            let rows = match new_ms {
                Some(next_ms) => conn
                    .execute(
                        "UPDATE scheduled_jobs SET next_run_at_ms = ?1
                         WHERE room_id = ?2 AND plugin_id = ?3 AND job_id = ?4
                           AND paused = 0 AND next_run_at_ms = ?5",
                        params![next_ms, room_id, plugin_id, job_id, expected_ms],
                    )
                    .map_err(db_err)?,
                None => conn
                    .execute(
                        "DELETE FROM scheduled_jobs
                         WHERE room_id = ?1 AND plugin_id = ?2 AND job_id = ?3
                           AND paused = 0 AND next_run_at_ms = ?4",
                        params![room_id, plugin_id, job_id, expected_ms],
                    )
                    .map_err(db_err)?,
            };
            Ok(rows > 0)
        })
        .await
    }

    async fn update_job_next_run(
        &self,
        room_id: &str,
        plugin_id: &str,
        job_id: &str,
        next_run_at: DateTime<Utc>,
    ) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let job_id = job_id.to_string();
        let next_ms = dt_to_ms(next_run_at);
        self.run(move |conn| {
            conn.execute(
                "UPDATE scheduled_jobs SET next_run_at_ms = ?1
                 WHERE room_id = ?2 AND plugin_id = ?3 AND job_id = ?4",
                params![next_ms, room_id, plugin_id, job_id],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn purge_plugin_data(&self, room_id: &str, plugin_id: &str) -> Result<()> {
        let room_id = room_id.to_string();
        let plugin_id = plugin_id.to_string();
        let prefix = format!("{plugin_id}:");
        self.run(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            tx.execute(
                "DELETE FROM room_plugins WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM room_aliases
                 WHERE room_id = ?1 AND substr(target, 1, length(?2)) = ?2",
                params![room_id, prefix],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM plugin_config WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM plugin_kv WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM reply_sessions WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM scheduled_jobs WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM secret_handoffs WHERE room_id = ?1 AND plugin_id = ?2",
                params![room_id, plugin_id],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn create_secret_handoff(&self, handoff: &DmSecretHandoff) -> Result<()> {
        let handoff = handoff.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO secret_handoffs
                    (code, room_id, plugin_id, config_key, user_id, adapter_instance_id, platform, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(code) DO UPDATE SET
                    room_id = excluded.room_id,
                    plugin_id = excluded.plugin_id,
                    config_key = excluded.config_key,
                    user_id = excluded.user_id,
                    adapter_instance_id = excluded.adapter_instance_id,
                    platform = excluded.platform,
                    expires_at_ms = excluded.expires_at_ms",
                params![
                    handoff.code,
                    handoff.room_id,
                    handoff.plugin_id,
                    handoff.config_key,
                    handoff.user_id,
                    handoff.adapter_instance_id,
                    handoff.platform,
                    dt_to_ms(handoff.expires_at),
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn get_secret_handoff(
        &self,
        code: &str,
        user_id: &str,
        adapter_instance_id: &str,
        platform: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DmSecretHandoff>> {
        let code = code.to_string();
        let user_id = user_id.to_string();
        let adapter_instance_id = adapter_instance_id.to_string();
        let platform = platform.to_string();
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let row = conn
                .query_row(
                    "SELECT code, room_id, plugin_id, config_key, user_id, adapter_instance_id, platform, expires_at_ms
                     FROM secret_handoffs WHERE code = ?1",
                    params![code],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, i64>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;

            match row {
                None => Ok(None),
                Some((c, _, _, _, _, _, _, exp_ms)) if exp_ms <= now_ms => {
                    conn.execute("DELETE FROM secret_handoffs WHERE code = ?1", params![c])
                        .map_err(db_err)?;
                    Ok(None)
                }
                Some((_, _, _, _, owner, inst, plat, _))
                    if owner != user_id || inst != adapter_instance_id || plat != platform =>
                {
                    Ok(None)
                }
                Some((
                    c,
                    room_id,
                    plugin_id,
                    config_key,
                    owner,
                    inst,
                    plat,
                    exp_ms,
                )) => Ok(Some(DmSecretHandoff {
                    code: c,
                    room_id,
                    plugin_id,
                    config_key,
                    user_id: owner,
                    adapter_instance_id: inst,
                    platform: plat,
                    expires_at: ms_to_dt(exp_ms)?,
                })),
            }
        })
        .await
    }

    async fn consume_secret_handoff(
        &self,
        code: &str,
        user_id: &str,
        adapter_instance_id: &str,
        platform: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DmSecretHandoff>> {
        let code = code.to_string();
        let user_id = user_id.to_string();
        let adapter_instance_id = adapter_instance_id.to_string();
        let platform = platform.to_string();
        let now_ms = dt_to_ms(now);
        self.run(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let row = tx
                .query_row(
                    "SELECT code, room_id, plugin_id, config_key, user_id, adapter_instance_id, platform, expires_at_ms
                     FROM secret_handoffs WHERE code = ?1",
                    params![code],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, i64>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_err)?;

            let result = match row {
                None => None,
                Some((c, _, _, _, _, _, _, exp_ms)) if exp_ms <= now_ms => {
                    tx.execute("DELETE FROM secret_handoffs WHERE code = ?1", params![c])
                        .map_err(db_err)?;
                    None
                }
                Some((_, _, _, _, owner, inst, plat, _))
                    if owner != user_id || inst != adapter_instance_id || plat != platform =>
                {
                    None
                }
                Some((
                    c,
                    room_id,
                    plugin_id,
                    config_key,
                    owner,
                    inst,
                    plat,
                    exp_ms,
                )) => {
                    tx.execute("DELETE FROM secret_handoffs WHERE code = ?1", params![c])
                        .map_err(db_err)?;
                    Some(DmSecretHandoff {
                        code: c,
                        room_id,
                        plugin_id,
                        config_key,
                        user_id: owner,
                        adapter_instance_id: inst,
                        platform: plat,
                        expires_at: ms_to_dt(exp_ms)?,
                    })
                }
            };
            tx.commit().map_err(db_err)?;
            Ok(result)
        })
        .await
    }

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()> {
        let entry = entry.clone();
        self.run(move |conn| {
            conn.execute(
                "INSERT INTO audit_log (room_id, plugin_id, level, event, detail, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    entry.room_id,
                    entry.plugin_id,
                    entry.level,
                    entry.event,
                    entry.detail,
                    dt_to_ms(entry.created_at),
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
        .await
    }

    async fn recent_audit(&self, room_id: &str, limit: usize) -> Result<Vec<AuditEntry>> {
        let room_id = room_id.to_string();
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.run(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT room_id, plugin_id, level, event, detail, created_at_ms
                     FROM audit_log
                     WHERE room_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![room_id, limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .map_err(db_err)?;
            let mut out = Vec::new();
            for row in rows {
                let (room_id, plugin_id, level, event, detail, created_ms) = row.map_err(db_err)?;
                out.push(AuditEntry {
                    room_id,
                    plugin_id,
                    level,
                    event,
                    detail,
                    created_at: ms_to_dt(created_ms)?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn prune_expired(&self, now: DateTime<Utc>, max_audit_per_room: usize) -> Result<()> {
        let now_ms = dt_to_ms(now);
        let max_audit = i64::try_from(max_audit_per_room).unwrap_or(i64::MAX);
        self.run(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            tx.execute(
                "DELETE FROM plugin_kv WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
                params![now_ms],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM reply_sessions WHERE expires_at_ms <= ?1",
                params![now_ms],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM secret_handoffs WHERE expires_at_ms <= ?1",
                params![now_ms],
            )
            .map_err(db_err)?;
            if max_audit > 0 {
                tx.execute(
                    "DELETE FROM audit_log
                     WHERE id IN (
                         SELECT id FROM (
                             SELECT id, ROW_NUMBER() OVER (PARTITION BY room_id ORDER BY id DESC) AS rn
                             FROM audit_log
                         ) WHERE rn > ?1
                     )",
                    params![max_audit],
                )
                .map_err(db_err)?;
            }
            tx.commit().map_err(db_err)?;
            Ok(())
        })
        .await
    }
}
