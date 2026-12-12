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
        AuditEntry, DmSecretHandoff, JobSchedule, ReplySession, RoomPluginState, ScheduledJob,
    };

    use super::{MemoryPersistence, SqlitePersistence};

    async fn run_shared_persistence_suite<P: PersistenceAdapter>(store: &P) {
        let now = Utc
            .timestamp_millis_opt(Utc::now().timestamp_millis())
            .unwrap();

        // 1. Room settings & prefix
        assert_eq!(store.get_room_settings("room-a").await.unwrap().prefix, "!");
        store.set_room_prefix("room-a", "/").await.unwrap();
        assert_eq!(store.get_room_settings("room-a").await.unwrap().prefix, "/");
        assert_eq!(store.get_room_settings("room-b").await.unwrap().prefix, "!");

        // 2. Room plugin state & ordering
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

        // 3. Aliases
        store
            .set_alias("room-a", "roll", "alpha:roll")
            .await
            .unwrap();
        store
            .set_alias("room-a", "ping", "beta:ping")
            .await
            .unwrap();
        assert_eq!(store.list_aliases("room-a").await.unwrap().len(), 2);
        store
            .delete_aliases_for_plugin("room-a", "alpha")
            .await
            .unwrap();
        assert_eq!(
            store.list_aliases("room-a").await.unwrap(),
            vec![("ping".into(), "beta:ping".into())]
        );

        // 4. Strict room + plugin isolation for config & KV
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

        // 5. KV with TTL expiry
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

        // 6. Quoted-reply sessions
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
                .get_reply_session("room-a", "bot-msg-1", now)
                .await
                .unwrap(),
            Some(session.clone())
        );
        // Room isolation
        assert_eq!(
            store
                .get_reply_session("room-b", "bot-msg-1", now)
                .await
                .unwrap(),
            None
        );
        // Expiry
        assert_eq!(
            store
                .get_reply_session("room-a", "bot-msg-1", now + Duration::minutes(10))
                .await
                .unwrap(),
            None
        );

        // 7. Scheduled jobs (pause, due, update)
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
        assert_eq!(store.due_jobs(now).await.unwrap().len(), 1);

        store
            .set_jobs_paused("room-a", "alpha", true)
            .await
            .unwrap();
        assert_eq!(store.due_jobs(now).await.unwrap().len(), 0);

        store
            .set_jobs_paused("room-a", "alpha", false)
            .await
            .unwrap();
        let next = now + Duration::hours(1);
        store
            .update_job_next_run("room-a", "alpha", "job-1", next)
            .await
            .unwrap();
        assert_eq!(store.due_jobs(now).await.unwrap().len(), 0);
        assert_eq!(store.due_jobs(next).await.unwrap().len(), 1);

        // 8. DM secret handoff (wrong user doesn't consume; right user consumes once)
        let handoff = DmSecretHandoff {
            code: "ABCD1234".into(),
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
                .consume_secret_handoff("ABCD1234", "other-user", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234", "admin-1", now)
                .await
                .unwrap(),
            Some(handoff)
        );
        // Single-use: second consumption fails.
        assert_eq!(
            store
                .consume_secret_handoff("ABCD1234", "admin-1", now)
                .await
                .unwrap(),
            None
        );

        // 9. Purge plugin data in room-a only; room-b remains intact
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
        // room-b untouched!
        assert_eq!(
            store
                .get_config("room-b", "alpha", "greeting")
                .await
                .unwrap(),
            Some(json!("hello B"))
        );

        // 10. Audit log
        store
            .append_audit(&AuditEntry {
                room_id: "room-a".into(),
                plugin_id: Some("alpha".into()),
                level: "warn".into(),
                event: "circuit_breaker".into(),
                detail: "paused after 5 failures".into(),
                created_at: now,
            })
            .await
            .unwrap();
        let audit = store.recent_audit("room-a", 10).await.unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].event, "circuit_breaker");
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

            // Leave state behind to verify durability across restart.
            store.set_room_prefix("room-restart", "?").await.unwrap();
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

        // Reopen DB from disk (simulates process restart).
        let reopened = SqlitePersistence::open(&db_path).unwrap();
        assert_eq!(
            reopened
                .get_room_settings("room-restart")
                .await
                .unwrap()
                .prefix,
            "?"
        );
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
}
