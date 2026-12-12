use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use tempfile::tempdir;
use uuid::Uuid;

use malabar_core::{
    ActionReceipt, AllowAllPolicy, EngineConfig, IncomingMessage, LocalFolderRegistry,
    MalabarEngine, PlatformAction, PlatformAdapter, PlatformCapability, Result, RoomEvent,
    RoomEventKind, RoomKey, RoomKind, SecretBox, Sender, SqlitePersistence,
};

struct RecordingAdapter {
    actions: Mutex<Vec<PlatformAction>>,
}

impl RecordingAdapter {
    fn new() -> Self {
        Self {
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

    fn last_id(&self) -> String {
        format!("m{}", self.actions.lock().unwrap().len())
    }
}

#[async_trait]
impl PlatformAdapter for RecordingAdapter {
    fn instance_id(&self) -> &str {
        "e2e-1"
    }
    fn platform(&self) -> &str {
        "e2e"
    }
    fn capabilities(&self) -> HashSet<PlatformCapability> {
        [
            PlatformCapability::SendText,
            PlatformCapability::Reply,
            PlatformCapability::DmInitiate,
        ]
        .into_iter()
        .collect()
    }
    async fn execute(&self, action: PlatformAction) -> Result<ActionReceipt> {
        let mut guard = self.actions.lock().unwrap();
        guard.push(action);
        Ok(ActionReceipt {
            message_id: Some(format!("m{}", guard.len())),
        })
    }
}

fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/plugins")
}

fn make_msg(
    room: &RoomKey,
    kind: RoomKind,
    user: &str,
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
                user_id: user.into(),
                display_name: Some(user.into()),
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

#[tokio::test]
async fn example_greeter_plugin_end_to_end_with_sqlite_and_dm_secret_handoff() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("greeter.db");
    let secrets = SecretBox::from_passphrase("e2e-secret-pass").unwrap();

    let group = RoomKey::new("e2e-1", "e2e", "team-room");
    let dm = RoomKey::new("e2e-1", "e2e", "dm:admin");

    let persistence = Arc::new(SqlitePersistence::open(&db_path).unwrap());
    let registry = Arc::new(LocalFolderRegistry::new(examples_dir()).unwrap());
    let engine = MalabarEngine::new(
        persistence,
        registry,
        Arc::new(AllowAllPolicy),
        EngineConfig {
            host_admins: [("e2e".into(), "host".into())].into_iter().collect(),
            secrets: Some(secrets.clone()),
        },
    );
    let adapter = Arc::new(RecordingAdapter::new());
    engine.register_adapter(adapter.clone());

    // Enable greeter and test defaults
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "admin",
            true,
            "!enable greeter",
            None,
        ))
        .await
        .unwrap();
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "bob",
            false,
            "!greet",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(adapter.messages().last().unwrap(), "Hello, bob.");

    // Configure greeting + excited boolean
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "admin",
            true,
            "!config greeter greeting Howdy",
            None,
        ))
        .await
        .unwrap();
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "admin",
            true,
            "!config greeter excited true",
            None,
        ))
        .await
        .unwrap();
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "bob",
            false,
            "!greet team",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(adapter.messages().last().unwrap(), "Howdy, team!! 🎉");

    // MemberJoin passive hook triggers greeter
    engine
        .handle_event(RoomEvent {
            room: group.clone(),
            room_kind: RoomKind::Group,
            kind: RoomEventKind::MemberJoin {
                user_id: "dana".into(),
                display_name: Some("Dana".into()),
                timestamp: Utc::now(),
            },
        })
        .await
        .unwrap();
    assert!(adapter.messages().last().unwrap().contains("Howdy, Dana!!"));

    // Secret VIP token via DM handoff
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "admin",
            true,
            "!config greeter vip_token",
            None,
        ))
        .await
        .unwrap();
    let dms = adapter.dms();
    assert_eq!(dms.len(), 1);
    let code = dms[0]
        .1
        .split("!secret ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    engine
        .handle_event(make_msg(
            &dm,
            RoomKind::Dm,
            "admin",
            false,
            &format!("!secret {code} top-secret-42"),
            None,
        ))
        .await
        .unwrap();
    engine
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "bob",
            false,
            "!badge",
            None,
        ))
        .await
        .unwrap();
    assert!(
        adapter
            .messages()
            .last()
            .unwrap()
            .contains("secret length: 13 chars")
    );
}

#[tokio::test]
async fn example_quickpoll_plugin_end_to_end_with_quoted_replies_and_scheduler_restart() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("poll.db");
    let group = RoomKey::new("e2e-1", "e2e", "lunch-group");
    let dm = RoomKey::new("e2e-1", "e2e", "dm:alice");

    let poll_msg_id = {
        let persistence = Arc::new(SqlitePersistence::open(&db_path).unwrap());
        let registry = Arc::new(LocalFolderRegistry::new(examples_dir()).unwrap());
        let engine = MalabarEngine::new(
            persistence,
            registry,
            Arc::new(AllowAllPolicy),
            EngineConfig::default(),
        );
        let adapter = Arc::new(RecordingAdapter::new());
        engine.register_adapter(adapter.clone());

        // quickpoll is group_only -> rejected in DM
        engine
            .handle_event(make_msg(
                &dm,
                RoomKind::Dm,
                "alice",
                false,
                "!enable quickpoll",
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

        // Enable in group and start a 5-second poll
        engine
            .handle_event(make_msg(
                &group,
                RoomKind::Group,
                "alice",
                true,
                "!enable quickpoll",
                None,
            ))
            .await
            .unwrap();
        engine
            .handle_event(make_msg(
                &group,
                RoomKind::Group,
                "alice",
                true,
                "!poll 5 Lunch today? | Ramen | Tacos | Sushi",
                None,
            ))
            .await
            .unwrap();
        let prompt = adapter.messages().last().unwrap().clone();
        assert!(prompt.contains("Lunch today?"));
        let poll_msg_id = adapter.last_id();

        // Alice votes 1 (Ramen), Bob votes 2 (Tacos), Alice changes vote to 2 (Tacos)
        engine
            .handle_event(make_msg(
                &group,
                RoomKind::Group,
                "alice",
                true,
                "1",
                Some(&poll_msg_id),
            ))
            .await
            .unwrap();
        assert!(adapter.messages().last().unwrap().contains("Ramen"));

        engine
            .handle_event(make_msg(
                &group,
                RoomKind::Group,
                "bob",
                false,
                "2",
                Some(&poll_msg_id),
            ))
            .await
            .unwrap();
        assert!(adapter.messages().last().unwrap().contains("Tacos"));

        engine
            .handle_event(make_msg(
                &group,
                RoomKind::Group,
                "alice",
                true,
                "Tacos",
                Some(&poll_msg_id),
            ))
            .await
            .unwrap();
        assert!(adapter.messages().last().unwrap().contains("Updated vote"));

        poll_msg_id
    };

    // Simulate process restart by reopening SQLite DB from disk and firing the persisted scheduler job!
    let persistence2 = Arc::new(SqlitePersistence::open(&db_path).unwrap());
    let registry2 = Arc::new(LocalFolderRegistry::new(examples_dir()).unwrap());
    let engine2 = MalabarEngine::new(
        persistence2,
        registry2,
        Arc::new(AllowAllPolicy),
        EngineConfig::default(),
    );
    let adapter2 = Arc::new(RecordingAdapter::new());
    engine2.register_adapter(adapter2.clone());

    // Advance clock past the 5s timer -> persisted close_poll job fires!
    let fired = engine2
        .tick_scheduler(Utc::now() + Duration::seconds(10))
        .await
        .unwrap();
    assert_eq!(fired, 1);

    let closing = adapter2.messages().last().unwrap().clone();
    assert!(closing.contains("Poll closed: Lunch today? (2 votes)"));
    assert!(closing.contains("2. Tacos — 2 (100%)"));

    // Quoting the poll message after close informs the user it's closed
    engine2
        .handle_event(make_msg(
            &group,
            RoomKind::Group,
            "charlie",
            false,
            "3",
            Some(&poll_msg_id),
        ))
        .await
        .unwrap();
    assert!(
        adapter2
            .messages()
            .last()
            .unwrap()
            .contains("already closed")
    );
}
