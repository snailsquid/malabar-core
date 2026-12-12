use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing_subscriber::EnvFilter;

use malabar_core::{
    ActionReceipt, AllowAllPolicy, CompositeRegistry, EngineConfig, IncomingMessage, IndexSource,
    LocalFolderRegistry, MalabarEngine, MarketplaceRegistry, MemoryPersistence, PersistenceAdapter,
    PlatformAction, PlatformAdapter, PlatformCapability, RegistryAdapter, Result, RoomEvent,
    RoomEventKind, RoomKey, RoomKind, SecretBox, Sender, SqlitePersistence,
};

struct CliPlatformAdapter {
    instance_id: String,
    next_msg_id: AtomicU64,
}

impl CliPlatformAdapter {
    fn new(instance_id: impl Into<String>) -> Self {
        Self {
            instance_id: instance_id.into(),
            next_msg_id: AtomicU64::new(1),
        }
    }

    fn alloc_id(&self) -> String {
        let id = self.next_msg_id.fetch_add(1, Ordering::SeqCst);
        format!("m{id}")
    }
}

#[async_trait]
impl PlatformAdapter for CliPlatformAdapter {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn platform(&self) -> &str {
        "cli"
    }

    fn capabilities(&self) -> HashSet<PlatformCapability> {
        [
            PlatformCapability::SendText,
            PlatformCapability::Reply,
            PlatformCapability::Mentions,
            PlatformCapability::Reactions,
            PlatformCapability::Polls,
            PlatformCapability::MediaReceive,
            PlatformCapability::MediaSend,
            PlatformCapability::DeleteMessage,
            PlatformCapability::EditMessage,
            PlatformCapability::GroupModeration,
            PlatformCapability::DmInitiate,
        ]
        .into_iter()
        .collect()
    }

    async fn execute(&self, action: PlatformAction) -> Result<ActionReceipt> {
        match action {
            PlatformAction::SendMessage {
                room,
                text,
                reply_to_message_id,
                media,
                ..
            } => {
                let id = self.alloc_id();
                let reply_note = reply_to_message_id
                    .as_deref()
                    .map(|r| format!(" (reply to {r})"))
                    .unwrap_or_default();
                let media_note = media
                    .as_ref()
                    .map(|m| format!("\n    [media {:?}: {}]", m.kind, m.url))
                    .unwrap_or_default();
                println!(
                    "\n🤖 [{}] #{}{reply_note}:\n  {}{media_note}",
                    id,
                    room.remote_room_id,
                    text.replace('\n', "\n  ")
                );
                Ok(ActionReceipt {
                    message_id: Some(id),
                })
            }
            PlatformAction::SendDm { user_id, text, .. } => {
                let id = self.alloc_id();
                println!(
                    "\n🔒 [{}] DM → @{user_id}:\n  {}",
                    id,
                    text.replace('\n', "\n  ")
                );
                Ok(ActionReceipt {
                    message_id: Some(id),
                })
            }
            PlatformAction::React {
                room,
                message_id,
                emoji,
            } => {
                println!(
                    "\n✨ #{} reacted {emoji} to [{message_id}]",
                    room.remote_room_id
                );
                Ok(ActionReceipt::default())
            }
            PlatformAction::DeleteMessage { room, message_id } => {
                println!(
                    "\n🗑️ #{} deleted message [{message_id}]",
                    room.remote_room_id
                );
                Ok(ActionReceipt::default())
            }
            PlatformAction::SendPoll {
                room,
                question,
                options,
                ..
            } => {
                let id = self.alloc_id();
                println!(
                    "\n📊 [{}] #{} native poll: {question} [{}]",
                    id,
                    room.remote_room_id,
                    options.join(" | ")
                );
                Ok(ActionReceipt {
                    message_id: Some(id),
                })
            }
        }
    }
}

#[derive(Clone, Copy)]
enum SimRole {
    Member,
    RoomAdmin,
    HostAdmin,
}

impl SimRole {
    fn label(self) -> &'static str {
        match self {
            SimRole::Member => "member",
            SimRole::RoomAdmin => "room_admin",
            SimRole::HostAdmin => "host_admin",
        }
    }
}

struct CliArgs {
    plugins_dir: PathBuf,
    plugins_dir_explicit: bool,
    marketplace: Option<String>,
    cache_dir: PathBuf,
    db_path: Option<PathBuf>,
    in_memory: bool,
    secret_key: String,
    using_default_dev_secret: bool,
}

fn parse_index_source(src: &str) -> IndexSource {
    if src.starts_with("https://") || src.starts_with("http://") {
        IndexSource::Url(src.to_string())
    } else {
        IndexSource::File(PathBuf::from(src))
    }
}

fn parse_args() -> CliArgs {
    let mut plugins_dir = PathBuf::from("examples/plugins");
    let mut plugins_dir_explicit = false;
    let mut marketplace = None;
    let mut cache_dir = PathBuf::from(".malabar-cache");
    let mut db_path = Some(PathBuf::from(".malabar-cli.db"));
    let mut in_memory = false;
    let (mut secret_key, mut using_default_dev_secret) = match std::env::var("MALABAR_SECRET_KEY") {
        Ok(val) if !val.trim().is_empty() => (val, false),
        _ => ("malabar-local-dev-passphrase".to_string(), true),
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--plugins" if i + 1 < args.len() => {
                plugins_dir = PathBuf::from(&args[i + 1]);
                plugins_dir_explicit = true;
                i += 2;
            }
            "--marketplace" if i + 1 < args.len() => {
                marketplace = Some(args[i + 1].clone());
                i += 2;
            }
            "--cache-dir" if i + 1 < args.len() => {
                cache_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--db" if i + 1 < args.len() => {
                db_path = Some(PathBuf::from(&args[i + 1]));
                in_memory = false;
                i += 2;
            }
            "--memory" => {
                in_memory = true;
                db_path = None;
                i += 1;
            }
            "--secret-key" if i + 1 < args.len() => {
                secret_key = args[i + 1].clone();
                using_default_dev_secret = false;
                i += 2;
            }
            "-h" | "--help" => {
                println!(
                    "malabar-cli — Interactive local simulator for malabar-core\n\n\
                     OPTIONS:\n  \
                     --plugins <dir>          Local plugins directory (default: examples/plugins)\n  \
                     --marketplace <url|path> Marketplace index.json URL or local file\n  \
                     --cache-dir <dir>        Git checkout cache directory (default: .malabar-cache)\n  \
                     --db <path>              SQLite database file (default: .malabar-cli.db)\n  \
                     --memory                 Use ephemeral in-memory persistence\n  \
                     --secret-key <pass>      Master passphrase for AES-256-GCM secret config"
                );
                std::process::exit(0);
            }
            _ => i += 1,
        }
    }

    CliArgs {
        plugins_dir,
        plugins_dir_explicit,
        marketplace,
        cache_dir,
        db_path,
        in_memory,
        secret_key,
        using_default_dev_secret,
    }
}

fn split_meta_args(input: &str, max_parts: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut rest = input.trim();
    if rest.is_empty() || max_parts == 0 {
        return parts;
    }
    for idx in 0..max_parts {
        if idx + 1 == max_parts {
            if !rest.is_empty() {
                parts.push(rest);
            }
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(pos) => {
                parts.push(&rest[..pos]);
                rest = rest[pos..].trim_start();
                if rest.is_empty() {
                    break;
                }
            }
            None => {
                parts.push(rest);
                break;
            }
        }
    }
    parts
}

fn print_sim_help() {
    println!(
        "\nSimulator meta-commands (start with `:`):\n  \
         :help                                 Show this simulator help\n  \
         :room group <name>                    Switch to a group room (e.g. `:room group general`)\n  \
         :room dm                              Switch to a 1-on-1 DM with the bot (for `!secret`)\n  \
         :user <name> [member|room_admin|host_admin]\n                                        \
         Switch sender & role (default: alice host_admin)\n  \
         :reply <msg_id> <text>                Quote-reply to a bot message ID (e.g. `:reply m4 1`)\n  \
         :join <name>                          Simulate a MemberJoin event in the current room\n  \
         :who                                  Show current room, user, and role\n  \
         :quit                                 Exit simulator\n\n\
         Try typing chat commands directly:\n  \
         !market                               List available plugins\n  \
         !enable greeter                       Enable the Room Greeter plugin\n  \
         !enable quickpoll                     Enable the timed Quick Poll plugin\n  \
         !help                                 See enabled commands"
    );
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = parse_args();
    if !cli.in_memory && cli.using_default_dev_secret {
        eprintln!(
            "Warning: using default local dev secret passphrase with persistent SQLite DB; set MALABAR_SECRET_KEY for real secrets."
        );
    }
    let persistence: Arc<dyn PersistenceAdapter> = if cli.in_memory {
        Arc::new(MemoryPersistence::new())
    } else {
        let path = cli
            .db_path
            .unwrap_or_else(|| PathBuf::from(".malabar-cli.db"));
        Arc::new(SqlitePersistence::open(&path)?)
    };

    let (registry, registry_summary): (Arc<dyn RegistryAdapter>, String) = match &cli.marketplace {
        Some(src) => {
            let market: Arc<dyn RegistryAdapter> = Arc::new(MarketplaceRegistry::new(
                parse_index_source(src),
                &cli.cache_dir,
            ));
            if cli.plugins_dir_explicit {
                let local: Arc<dyn RegistryAdapter> =
                    Arc::new(LocalFolderRegistry::new(&cli.plugins_dir)?);
                (
                    Arc::new(CompositeRegistry::new(vec![local, market])),
                    format!("{} + marketplace ({src})", cli.plugins_dir.display()),
                )
            } else {
                (market, format!("marketplace ({src})"))
            }
        }
        None => (
            Arc::new(LocalFolderRegistry::new(&cli.plugins_dir)?),
            cli.plugins_dir.display().to_string(),
        ),
    };
    let policy = Arc::new(AllowAllPolicy);

    let mut host_admins = HashSet::new();
    host_admins.insert(("cli".to_string(), "alice".to_string()));
    host_admins.insert(("cli".to_string(), "host".to_string()));

    let engine = Arc::new(MalabarEngine::new(
        persistence,
        registry,
        policy,
        EngineConfig {
            host_admins,
            secrets: Some(SecretBox::from_passphrase(&cli.secret_key)?),
        },
    ));

    let adapter = Arc::new(CliPlatformAdapter::new("cli-1"));
    engine.register_adapter(adapter.clone());

    let (shutdown_tx, sched_handle) = engine.spawn_scheduler(Duration::from_millis(500));

    let mut current_room_name = "general".to_string();
    let mut current_room_kind = RoomKind::Group;
    let mut current_user = "alice".to_string();
    let mut current_role = SimRole::HostAdmin;

    println!("╔════════════════════════════════════════════════════════════╗");
    println!("║  Malabar Core — Interactive Chat & Plugin Simulator        ║");
    println!("╚════════════════════════════════════════════════════════════╝");
    println!(
        "Registry: {registry_summary} | Persistence: {}",
        if cli.in_memory {
            "in-memory"
        } else {
            "SQLite WAL"
        }
    );
    println!("Type `:help` for simulator controls, or start with `!market` and `!help`.\n");

    let stdin = BufReader::new(io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = io::stdout();

    loop {
        let room_tag = match current_room_kind {
            RoomKind::Group => format!("#{current_room_name}"),
            RoomKind::Dm => format!("DM:@{current_user}"),
        };
        let prompt = format!(
            "\n[{room_tag} | @{current_user} ({})] > ",
            current_role.label()
        );
        stdout.write_all(prompt.as_bytes()).await?;
        stdout.flush().await?;

        let Some(line) = lines.next_line().await? else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(meta) = trimmed.strip_prefix(':') {
            let parts = split_meta_args(meta, 3);
            match parts.first().copied().unwrap_or("") {
                "quit" | "exit" | "q" => break,
                "help" | "h" => print_sim_help(),
                "who" => {
                    println!(
                        "Room: {room_tag} ({:?}) | User: @{current_user} | Role: {}",
                        current_room_kind,
                        current_role.label()
                    );
                }
                "room" => {
                    let kind_arg = parts.get(1).copied().unwrap_or("");
                    match kind_arg {
                        "group" | "g" => {
                            let name = parts.get(2).copied().unwrap_or("general").trim();
                            current_room_kind = RoomKind::Group;
                            current_room_name = if name.is_empty() {
                                "general".to_string()
                            } else {
                                name.to_string()
                            };
                            println!("Switched to group room #{current_room_name}.");
                        }
                        "dm" => {
                            current_room_kind = RoomKind::Dm;
                            println!(
                                "Switched to DM with bot as @{current_user} (auto room_admin)."
                            );
                        }
                        _ => println!("Usage: `:room group <name>` or `:room dm`"),
                    }
                }
                "user" => {
                    let Some(name) = parts.get(1).map(|s| s.trim()).filter(|s| !s.is_empty())
                    else {
                        println!("Usage: `:user <name> [member|room_admin|host_admin]`");
                        continue;
                    };
                    let role = match parts.get(2).map(|s| s.trim()).unwrap_or("member") {
                        "host_admin" | "host" => SimRole::HostAdmin,
                        "room_admin" | "admin" => SimRole::RoomAdmin,
                        "member" => SimRole::Member,
                        other => {
                            println!(
                                "Unknown role `{other}`. Use member, room_admin, or host_admin."
                            );
                            continue;
                        }
                    };
                    current_user = name.to_string();
                    if matches!(role, SimRole::HostAdmin)
                        && current_user != "alice"
                        && current_user != "host"
                    {
                        println!(
                            "Note: host_admin users in this simulator are `alice` and `host`; using room_admin permissions for @{current_user}."
                        );
                        current_role = SimRole::RoomAdmin;
                    } else {
                        current_role = role;
                    }
                    println!(
                        "Switched sender to @{current_user} ({}).",
                        current_role.label()
                    );
                }
                "join" => {
                    let joiner = parts.get(1).copied().unwrap_or("charlie").trim();
                    let room = build_room_key(&current_room_name, current_room_kind, &current_user);
                    let ev = RoomEvent {
                        room,
                        room_kind: current_room_kind,
                        kind: RoomEventKind::MemberJoin {
                            user_id: joiner.to_lowercase(),
                            display_name: Some(joiner.to_string()),
                            timestamp: Utc::now(),
                        },
                    };
                    if let Err(e) = engine.handle_event(ev).await {
                        println!("Error handling join event: {e}");
                    }
                }
                "reply" => {
                    if parts.len() < 3 {
                        println!("Usage: `:reply <msg_id> <text>` (e.g. `:reply m4 1`)");
                        continue;
                    }
                    let target_id = parts[1].trim().to_string();
                    let text = parts[2].trim().to_string();
                    dispatch_user_message(
                        &engine,
                        &adapter,
                        &current_room_name,
                        current_room_kind,
                        &current_user,
                        current_role,
                        text,
                        Some(target_id),
                    )
                    .await;
                }
                other => println!("Unknown simulator command `:{other}`. Type `:help`."),
            }
            continue;
        }

        dispatch_user_message(
            &engine,
            &adapter,
            &current_room_name,
            current_room_kind,
            &current_user,
            current_role,
            trimmed.to_string(),
            None,
        )
        .await;
    }

    let _ = shutdown_tx.send(true);
    let _ = sched_handle.await;
    println!("\nBye!");
    Ok(())
}

fn build_room_key(room_name: &str, kind: RoomKind, user: &str) -> RoomKey {
    let remote = match kind {
        RoomKind::Group => room_name.to_string(),
        RoomKind::Dm => format!("dm:{user}"),
    };
    RoomKey::new("cli-1", "cli", remote)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_user_message(
    engine: &MalabarEngine,
    adapter: &CliPlatformAdapter,
    room_name: &str,
    room_kind: RoomKind,
    user: &str,
    role: SimRole,
    text: String,
    reply_to: Option<String>,
) {
    let room = build_room_key(room_name, room_kind, user);
    let msg_id = adapter.alloc_id();
    let ev = RoomEvent {
        room,
        room_kind,
        kind: RoomEventKind::Message(IncomingMessage {
            message_id: msg_id,
            sender: Sender {
                user_id: user.to_string(),
                display_name: Some(user.to_string()),
                is_platform_admin: matches!(role, SimRole::RoomAdmin | SimRole::HostAdmin),
            },
            text,
            reply_to_message_id: reply_to,
            mentions: vec![],
            attachments: vec![],
            timestamp: Utc::now(),
        }),
    };
    if let Err(e) = engine.handle_event(ev).await {
        println!("Error: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_index_source_distinguishes_urls_and_files() {
        assert!(matches!(
            parse_index_source(
                "https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json"
            ),
            IndexSource::Url(_)
        ));
        assert!(matches!(
            parse_index_source("./index.json"),
            IndexSource::File(_)
        ));
    }
}
