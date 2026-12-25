pub mod memory;
pub mod sqlite;

pub use memory::MemoryPersistence;
pub use sqlite::SqlitePersistence;

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};
    use semver::Version;
    use serde_json::json;
    use tempfile::tempdir;

    use crate::ports::PersistenceAdapter;
    use crate::types::{
        AuditEntry, DmSecretHandoff, JobSchedule, ReplySession, RoomKind, RoomPluginState,
        RoomSettings, ScheduledJob,
    };

    use super::{MemoryPersistence, SqlitePersistence};

    async fn run_shared_persistence_suite<P: PersistenceAdapter>(store: &P) {
        let now = Utc
            .timestamp_millis_opt(Utc::now().timestamp_millis())
            .unwrap();

        let default_settings = RoomSettings::default();
        assert_eq!(default_settings.prefix, ".");
        assert_eq!(
            store.get_room_settings("room-a").await.unwrap(),
            default_settings
        );
        store.set_room_prefix("room-a", "/").await.unwrap();
        store.set_room_kind("room-a", RoomKind::Dm).await.unwrap();
        store
            .set_room_timezone("room-a", "Asia/Jakarta")
            .await
            .unwrap();
        let settings = store.get_room_settings("room-a").await.unwrap();
        assert_eq!(settings.prefix, "/");
        assert_eq!(settings.room_kind, Some(RoomKind::Dm));
        assert_eq!(settings.timezone, "Asia/Jakarta");

        // Updating prefix or room_kind must preserve timezone.
        store.set_room_prefix("room-a", "?").await.unwrap();
        store
            .set_room_kind("room-a", RoomKind::Group)
            .await
            .unwrap();
        let settings = store.get_room_settings("room-a").await.unwrap();
        assert_eq!(settings.prefix, "?");
        assert_eq!(settings.room_kind, Some(RoomKind::Group));
        assert_eq!(settings.timezone, "Asia/Jakarta");

        // Upserting timezone on a room with no row yet preserves default prefix and room_kind.
        store
            .set_room_timezone("room-tz-only", "America/New_York")
            .await
            .unwrap();
        let tz_only = store.get_room_settings("room-tz-only").await.unwrap();
        assert_eq!(tz_only.prefix, default_settings.prefix);
        assert_eq!(tz_only.room_kind, None);
        assert_eq!(tz_only.timezone, "America/New_York");

        store
            .set_room_kind("room-b", RoomKind::Group)
            .await
            .unwrap();
        let room_b = store.get_room_settings("room-b").await.unwrap();
        assert_eq!(room_b.prefix, default_settings.prefix);
        assert_eq!(room_b.room_kind, Some(RoomKind::Group));
        assert_eq!(room_b.timezone, default_settings.timezone);

        let p1 = RoomPluginState {
            room_id: "room-a".into(),
            plugin_id: "alpha".into(),
            enabled: true,
            paused_reason: None,
            installed_version: Version::new(1, 0, 0),
            enabled_at: now - Duration::seconds(10),
        };
        let p2 = RoomPluginState {
            room_id: "room-a".into(),
            plugin_id: "beta".into(),
            enabled: true,
            paused_reason: None,
            installed_version: Version::new(2, 1, 0),
            enabled_at: now,
        };
        store.upsert_room_plugin(&p2).await.unwrap();
        store.upsert_room_plugin(&p1).await.unwrap();

        let listed = store.list_room_plugins("room-a").await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].plugin_id, "alpha");
        assert_eq!(listed[1].plugin_id, "beta");

        let all = store.list_all_room_plugins().await.unwrap();
        assert_eq!(all.len(), 2);

        store.set_alias("room-a", "roll", "a_b:roll").await.unwrap();
        store.set_alias("room-a", "spin", "axb:spin").await.unwrap();
        store
            .delete_aliases_for_plugin("room-a", "a_b")
            .await
            .unwrap();
        assert_eq!(
            store.list_aliases("room-a").await.unwrap(),
            vec![("spin".into(), "axb:spin".into())]
        );
        store.set_alias("room-a", "roll", "a_b:roll").await.unwrap();
        store.purge_plugin_data("room-a", "a_b").await.unwrap();
        assert_eq!(
            store.list_aliases("room-a").await.unwrap(),
            vec![("spin".into(), "axb:spin".into())]
        );

        store
            .set_config("room-a", "alpha", "greeting", json!("hello A"))
            .await
            .unwrap();
        store
            .set_config("room-b", "alpha", "greeting", json!("hello B"))
            .await
            .unwrap();
        store
            .set_config("room-a", "beta", "greeting", json!("beta A"))
            .await
            .unwrap();

        assert_eq!(
            store
                .get_config("room-a", "alpha", "greeting")
                .await
                .unwrap(),
            Some(json!("hello A"))
        );
        assert_eq!(
            store
                .get_config("room-b", "alpha", "greeting")
                .await
                .unwrap(),
            Some(json!("hello B"))
        );
        assert_eq!(
            store
                .get_config("room-a", "beta", "greeting")
                .await
                .unwrap(),
            Some(json!("beta A"))
        );

        store
            .kv_set("room-a", "alpha", "k:persist", json!({"n": 1}), None)
            .await
            .unwrap();
        store
            .kv_set(
                "room-a",
                "alpha",
                "k:short",
                json!({"n": 2}),
                Some(now + Duration::seconds(30)),
            )
            .await
            .unwrap();
        store
            .kv_set("room-b", "alpha", "k:persist", json!({"n": 99}), None)
            .await
            .unwrap();

        assert_eq!(store.kv_count("room-a", "alpha", now).await.unwrap(), 2);
        assert_eq!(
            store
                .kv_list_keys("room-a", "alpha", Some("k:"), now)
                .await
                .unwrap(),
            vec!["k:persist".to_string(), "k:short".to_string()]
        );

        let later = now + Duration::seconds(60);
        assert_eq!(
            store
                .kv_get("room-a", "alpha", "k:short", later)
                .await
                .unwrap(),
            None
        );
        assert_eq!(store.kv_count("room-a", "alpha", later).await.unwrap(), 1);
        assert_eq!(
            store
                .kv_get("room-b", "alpha", "k:persist", later)
                .await
                .unwrap(),
            Some(json!({"n": 99}))
        );

        let session = ReplySession {
            message_id: "bot-msg-1".into(),
            room_id: "room-a".into(),
            plugin_id: "alpha".into(),
            session_id: "poll-42".into(),
            only_user_id: Some("u1".into()),
            single_use: true,
            expires_at: now + Duration::minutes(5),
        };
        store.bind_reply_session(&session).await.unwrap();
        assert_eq!(
            store
                .consume_reply_session("room-a", "bot-msg-1", "u2", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .consume_reply_session("room-b", "bot-msg-1", "u1", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .consume_reply_session("room-a", "bot-msg-1", "u1", now)
                .await
                .unwrap(),
            Some(session.clone())
        );
        assert_eq!(
            store
                .consume_reply_session("room-a", "bot-msg-1", "u1", now)
                .await
                .unwrap(),
            None
        );

        let job = ScheduledJob {
            job_id: "job-1".into(),
            room_id: "room-a".into(),
            plugin_id: "alpha".into(),
            name: "remind".into(),
            payload: json!({"text": "standup"}),
            schedule: JobSchedule::OneShot {
                run_at: now - Duration::seconds(5),
                max_delay_secs: Some(3600),
            },
            next_run_at: now - Duration::seconds(5),
            paused: false,
        };
        store.upsert_job(&job).await.unwrap();
        assert_eq!(store.list_room_jobs("room-a").await.unwrap().len(), 1);
        assert!(store.list_room_jobs("room-b").await.unwrap().is_empty());
        assert_eq!(store.due_jobs(now).await.unwrap().len(), 1);

        let next = now + Duration::hours(1);
        assert!(
            store
                .claim_due_job("room-a", "alpha", "job-1", job.next_run_at, Some(next))
                .await
                .unwrap()
        );
        assert!(
            !store
                .claim_due_job("room-a", "alpha", "job-1", job.next_run_at, Some(next))
                .await
                .unwrap()
        );
        assert_eq!(store.due_jobs(now).await.unwrap().len(), 0);
        assert_eq!(store.due_jobs(next).await.unwrap().len(), 1);

        let handoff = DmSecretHandoff {
            code: "ABCD1234EFGH5678".into(),
            room_id: "room-a".into(),
            plugin_id: "alpha".into(),
            config_key: "api_key".into(),
            user_id: "admin-1".into(),
            adapter_instance_id: "wa-1".into(),
            platform: "whatsapp".into(),
            expires_at: now + Duration::minutes(10),
        };
        store.create_secret_handoff(&handoff).await.unwrap();
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234EFGH5678", "other-user", "wa-1", "whatsapp", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234EFGH5678", "admin-1", "wa-2", "whatsapp", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234EFGH5678", "admin-1", "wa-1", "discord", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .get_secret_handoff("ABCD1234EFGH5678", "admin-1", "wa-1", "whatsapp", now)
                .await
                .unwrap(),
            Some(handoff.clone())
        );
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234EFGH5678", "admin-1", "wa-1", "whatsapp", now)
                .await
                .unwrap(),
            Some(handoff.clone())
        );
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234EFGH5678", "admin-1", "wa-1", "whatsapp", now)
                .await
                .unwrap(),
            None
        );

        let purge_handoff = DmSecretHandoff {
            code: "PURGE999900001111".into(),
            ..handoff
        };
        store.create_secret_handoff(&purge_handoff).await.unwrap();

        store.purge_plugin_data("room-a", "alpha").await.unwrap();
        assert!(
            store
                .get_room_plugin("room-a", "alpha")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_config("room-a", "alpha", "greeting")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(store.kv_count("room-a", "alpha", now).await.unwrap(), 0);
        assert!(store.list_jobs("room-a", "alpha").await.unwrap().is_empty());
        assert!(
            store
                .get_secret_handoff("PURGE999900001111", "admin-1", "wa-1", "whatsapp", now)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .get_config("room-b", "alpha", "greeting")
                .await
                .unwrap(),
            Some(json!("hello B"))
        );

        for i in 0..5 {
            store
                .append_audit(&AuditEntry {
                    room_id: "room-a".into(),
                    plugin_id: Some("alpha".into()),
                    level: "warn".into(),
                    event: format!("ev-{i}"),
                    detail: "test".into(),
                    created_at: now + Duration::seconds(i),
                })
                .await
                .unwrap();
        }
        store
            .prune_expired(now + Duration::hours(2), 2)
            .await
            .unwrap();
        let audit = store.recent_audit("room-a", 10).await.unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0].event, "ev-4");
        assert_eq!(audit[1].event, "ev-3");
    }

    #[tokio::test]
    async fn memory_persistence_passes_suite() {
        let store = MemoryPersistence::new();
        run_shared_persistence_suite(&store).await;
    }

    #[tokio::test]
    async fn sqlite_persistence_passes_suite_and_survives_restart() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("malabar.db");

        {
            let store = SqlitePersistence::open(&db_path).unwrap();
            run_shared_persistence_suite(&store).await;

            store.set_room_prefix("room-restart", "?").await.unwrap();
            store
                .set_room_kind("room-restart", RoomKind::Dm)
                .await
                .unwrap();
            store
                .set_room_timezone("room-restart", "Asia/Jakarta")
                .await
                .unwrap();
            store
                .set_config("room-restart", "poll", "default_mins", json!(15))
                .await
                .unwrap();
            store
                .kv_set("room-restart", "poll", "active", json!({"id": 7}), None)
                .await
                .unwrap();
            store
                .upsert_job(&ScheduledJob {
                    job_id: "persist-job".into(),
                    room_id: "room-restart".into(),
                    plugin_id: "poll".into(),
                    name: "close".into(),
                    payload: json!({"poll": 7}),
                    schedule: JobSchedule::Cron {
                        expr: "0 9 * * *".into(),
                    },
                    next_run_at: Utc::now() + Duration::hours(1),
                    paused: false,
                })
                .await
                .unwrap();
        }

        let reopened = SqlitePersistence::open(&db_path).unwrap();
        let rs = reopened.get_room_settings("room-restart").await.unwrap();
        assert_eq!(rs.prefix, "?");
        assert_eq!(rs.room_kind, Some(RoomKind::Dm));
        assert_eq!(rs.timezone, "Asia/Jakarta");
        assert_eq!(
            reopened
                .get_config("room-restart", "poll", "default_mins")
                .await
                .unwrap(),
            Some(json!(15))
        );
        assert_eq!(
            reopened
                .kv_get("room-restart", "poll", "active", Utc::now())
                .await
                .unwrap(),
            Some(json!({"id": 7}))
        );
        let jobs = reopened.list_jobs("room-restart", "poll").await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].job_id, "persist-job");
    }

    #[tokio::test]
    async fn sqlite_migrates_pre_timezone_schema_with_utc_default() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy_v2.db");

        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE room_settings (
                     room_id   TEXT PRIMARY KEY,
                     prefix    TEXT NOT NULL,
                     room_kind TEXT
                 );
                 INSERT INTO room_settings (room_id, prefix, room_kind)
                 VALUES ('legacy-room', '/', 'group');
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        }

        let store = SqlitePersistence::open(&db_path).unwrap();
        let settings = store.get_room_settings("legacy-room").await.unwrap();
        assert_eq!(settings.prefix, "/");
        assert_eq!(settings.room_kind, Some(RoomKind::Group));
        assert_eq!(settings.timezone, "UTC");

        store
            .set_room_timezone("legacy-room", "Europe/London")
            .await
            .unwrap();
        let updated = store.get_room_settings("legacy-room").await.unwrap();
        assert_eq!(updated.prefix, "/");
        assert_eq!(updated.room_kind, Some(RoomKind::Group));
        assert_eq!(updated.timezone, "Europe/London");
    }
}
