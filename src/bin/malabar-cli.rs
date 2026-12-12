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
    ActionReceipt, AllowAllPolicy, CompositeRegistry, CoreError, EngineConfig, IncomingMessage,
    IndexSource, LocalFolderRegistry, MalabarEngine, MarketplaceRegistry, MemoryPersistence,
    PersistenceAdapter, PlatformAction, PlatformAdapter, PlatformCapability, RegistryAdapter,
    Result, RoomEvent, RoomEventKind, RoomKey, RoomKind, SecretBox, Sender, SqlitePersistence,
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

const CLI_HELP: &str = "\
malabar-cli — Interactive local simulator for malabar-core

OPTIONS:
  --plugins <dir>          Local plugins directory (default: examples/plugins when --marketplace is unset;
                           passing both layers local plugins over the marketplace)
  --marketplace <url|path> Marketplace index.json https:// URL or local file
                           (disables default examples/plugins unless --plugins is also passed)
  --cache-dir <dir>        Git checkout cache directory for --marketplace (default: .malabar-cache)
  --db <path>              SQLite database file (default: .malabar-cli.db)
  --memory                 Use ephemeral in-memory persistence
  --secret-key <pass>      Master passphrase for AES-256-GCM secret config";

#[derive(Debug)]
struct CliArgs {
    plugins_dir: PathBuf,
    plugins_dir_explicit: bool,
    marketplace: Option<IndexSource>,
    cache_dir: PathBuf,
    db_path: Option<PathBuf>,
    in_memory: bool,
    secret_key: String,
    using_default_dev_secret: bool,
}

#[derive(Debug)]
enum ParseOutcome {
    Help,
    Run(CliArgs),
}

fn parse_index_source(src: &str) -> std::result::Result<IndexSource, String> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return Err("--marketplace value cannot be empty".into());
    }
    if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed)
            .map_err(|e| format!("invalid --marketplace URL '{trimmed}': {e}"))?;
        if parsed.scheme() != "https" {
            return Err(format!(
                "unsupported --marketplace URL scheme '{}' (only https:// URLs or local file paths are supported)",
                parsed.scheme()
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("--marketplace URLs with embedded credentials are not allowed".into());
        }
        Ok(IndexSource::Url(parsed.to_string()))
    } else {
        Ok(IndexSource::File(PathBuf::from(trimmed)))
    }
}

fn redact_index_source_for_display(src: &IndexSource) -> String {
    match src {
        IndexSource::Url(raw) => match url::Url::parse(raw) {
            Ok(mut parsed) => {
                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);
                parsed.set_query(None);
                parsed.set_fragment(None);
                parsed.to_string()
            }
            Err(_) => raw.clone(),
        },
        IndexSource::File(path) => path.display().to_string(),
        IndexSource::Inline(_) => "<inline>".into(),
    }
}

fn next_flag_value(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    reject_flag_like: bool,
) -> std::result::Result<String, String> {
    let val = if let Some(v) = inline {
        *idx += 1;
        v.to_string()
    } else if *idx + 1 < args.len() {
        let v = args[*idx + 1].clone();
        if reject_flag_like && v.starts_with("--") {
            return Err(format!("missing value for {flag} (got flag '{v}')"));
        }
        *idx += 2;
        v
    } else {
        return Err(format!("missing value for {flag}"));
    };
    if val.trim().is_empty() {
        return Err(format!("{flag} value cannot be empty"));
    }
    Ok(val)
}

fn parse_args_from(
    args: &[String],
    env_secret: Option<String>,
) -> std::result::Result<ParseOutcome, String> {
    let mut plugins_dir = PathBuf::from("examples/plugins");
    let mut plugins_dir_explicit = false;
    let mut marketplace = None;
    let mut cache_dir = PathBuf::from(".malabar-cache");
    let mut cache_dir_explicit = false;
    let mut db_path = Some(PathBuf::from(".malabar-cli.db"));
    let mut in_memory = false;
    let (mut secret_key, mut using_default_dev_secret) = match env_secret {
        Some(val) if !val.trim().is_empty() => (val, false),
        _ => ("malabar-local-dev-passphrase".to_string(), true),
    };

    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (raw, None),
        };
        match flag {
            "--plugins" => {
                let v = next_flag_value("--plugins", inline, args, &mut i, true)?;
                plugins_dir = PathBuf::from(v);
                plugins_dir_explicit = true;
            }
            "--marketplace" => {
                let v = next_flag_value("--marketplace", inline, args, &mut i, true)?;
                marketplace = Some(parse_index_source(&v)?);
            }
            "--cache-dir" => {
                let v = next_flag_value("--cache-dir", inline, args, &mut i, true)?;
                cache_dir = PathBuf::from(v);
                cache_dir_explicit = true;
            }
            "--db" => {
                let v = next_flag_value("--db", inline, args, &mut i, true)?;
                db_path = Some(PathBuf::from(v));
                in_memory = false;
            }
            "--memory" => {
                if inline.is_some() {
                    return Err("--memory does not take a value".into());
                }
                in_memory = true;
                db_path = None;
                i += 1;
            }
            "--secret-key" => {
                let v = next_flag_value("--secret-key", inline, args, &mut i, false)?;
                secret_key = v;
                using_default_dev_secret = false;
            }
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    if cache_dir_explicit && marketplace.is_none() {
        return Err("--cache-dir requires --marketplace".into());
    }

    Ok(ParseOutcome::Run(CliArgs {
        plugins_dir,
        plugins_dir_explicit,
        marketplace,
        cache_dir,
        db_path,
        in_memory,
        secret_key,
        using_default_dev_secret,
    }))
}

async fn build_registry(cli: &CliArgs) -> Result<(Arc<dyn RegistryAdapter>, String)> {
    if cli.plugins_dir_explicit && !cli.plugins_dir.is_dir() {
        return Err(CoreError::Registry(format!(
            "plugins directory '{}' does not exist or is not a directory",
            cli.plugins_dir.display()
        )));
    }

    match &cli.marketplace {
        Some(source) => {
            let market = Arc::new(MarketplaceRegistry::new(source.clone(), &cli.cache_dir));
            market.reload().await?;
            let market_summary = format!(
                "marketplace ({}, cache: {})",
                redact_index_source_for_display(source),
                cli.cache_dir.display()
            );
            if cli.plugins_dir_explicit {
                let local: Arc<dyn RegistryAdapter> =
                    Arc::new(LocalFolderRegistry::new(&cli.plugins_dir)?);
                let market_adapter: Arc<dyn RegistryAdapter> = market;
                Ok((
                    Arc::new(CompositeRegistry::new(vec![local, market_adapter])),
                    format!("{} + {market_summary}", cli.plugins_dir.display()),
                ))
            } else {
                Ok((market, market_summary))
            }
        }
        None => Ok((
            Arc::new(LocalFolderRegistry::new(&cli.plugins_dir)?),
            cli.plugins_dir.display().to_string(),
        )),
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

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args_from(&raw_args, std::env::var("MALABAR_SECRET_KEY").ok()) {
        Ok(ParseOutcome::Help) => {
            println!("{CLI_HELP}");
            return Ok(());
        }
        Ok(ParseOutcome::Run(cli)) => cli,
        Err(msg) => {
            eprintln!("Error: {msg}");
            std::process::exit(2);
        }
    };
    if !cli.in_memory && cli.using_default_dev_secret {
        eprintln!(
            "Warning: using default local dev secret passphrase with persistent SQLite DB; set MALABAR_SECRET_KEY for real secrets."
        );
    }
    let (registry, registry_summary) = build_registry(&cli).await?;
    let persistence: Arc<dyn PersistenceAdapter> = if cli.in_memory {
        Arc::new(MemoryPersistence::new())
    } else {
        let path = cli
            .db_path
            .unwrap_or_else(|| PathBuf::from(".malabar-cli.db"));
        Arc::new(SqlitePersistence::open(&path)?)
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
    use serde_json::json;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_index_source_validates_schemes_case_whitespace_and_files() {
        let url = "https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json";
        match parse_index_source(&format!("  {url}  ")).unwrap() {
            IndexSource::Url(got) => assert_eq!(got, url),
            other => panic!("expected Url, got {other:?}"),
        }

        match parse_index_source("HTTPS://EXAMPLE.COM/index.json").unwrap() {
            IndexSource::Url(got) => assert_eq!(got, "https://example.com/index.json"),
            other => panic!("expected normalized Url, got {other:?}"),
        }

        match parse_index_source("  ./index.json ").unwrap() {
            IndexSource::File(p) => assert_eq!(p, PathBuf::from("./index.json")),
            other => panic!("expected File, got {other:?}"),
        }

        for bad in [
            "",
            "   ",
            "http://example.com/index.json",
            "HTTP://example.com/index.json",
            "file:///tmp/index.json",
            "ftp://example.com/index.json",
            "htps://example.com/index.json",
            "https://user:pass@example.com/index.json",
        ] {
            assert!(
                parse_index_source(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn redact_index_source_strips_query_and_fragment() {
        let src = IndexSource::Url("https://example.com/index.json?token=secret#frag".into());
        assert_eq!(
            redact_index_source_for_display(&src),
            "https://example.com/index.json"
        );
    }

    #[test]
    fn parse_args_from_handles_valid_and_invalid_combinations() {
        assert!(matches!(
            parse_args_from(&vec_args(&["--help"]), None).unwrap(),
            ParseOutcome::Help
        ));

        let ParseOutcome::Run(cli) = parse_args_from(
            &vec_args(&[
                "--marketplace=https://example.com/index.json",
                "--cache-dir=/tmp/mcache",
                "--plugins",
                "/tmp/plugs",
                "--memory",
            ]),
            None,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(cli.plugins_dir_explicit);
        assert_eq!(cli.plugins_dir, PathBuf::from("/tmp/plugs"));
        assert_eq!(cli.cache_dir, PathBuf::from("/tmp/mcache"));
        assert!(cli.in_memory);
        assert!(matches!(cli.marketplace, Some(IndexSource::Url(_))));

        for bad in [
            vec_args(&["--marketplace"]),
            vec_args(&["--marketplace", "--memory"]),
            vec_args(&["--marketplace="]),
            vec_args(&["--marketplace", "http://example.com/index.json"]),
            vec_args(&["--cache-dir", "/tmp/cache"]),
            vec_args(&["--unknown-flag"]),
            vec_args(&["--memory=true"]),
        ] {
            assert!(
                parse_args_from(&bad, None).is_err(),
                "expected {bad:?} to fail"
            );
        }
    }

    #[tokio::test]
    async fn build_registry_supports_local_marketplace_composite_and_fail_fast() {
        let tmp = tempfile::tempdir().unwrap();

        let local_dir = tmp.path().join("local-plugins");
        let shared_dir = local_dir.join("shared");
        std::fs::create_dir_all(&shared_dir).unwrap();
        std::fs::write(
            shared_dir.join("plugin.json"),
            json!({
                "id": "shared",
                "name": "Local Shared",
                "version": "2.0.0",
                "description": "Local override",
                "entry": "index.js"
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(shared_dir.join("index.js"), "export default {};").unwrap();

        let index_path = tmp.path().join("index.json");
        let sha = "a".repeat(40);
        std::fs::write(
            &index_path,
            json!({
                "version": 1,
                "plugins": [
                    {
                        "id": "shared",
                        "name": "Market Shared",
                        "version": "1.0.0",
                        "description": "From marketplace",
                        "repo_url": "https://github.com/example/shared.git",
                        "pinned_sha": sha
                    },
                    {
                        "id": "market_only",
                        "name": "Market Only",
                        "version": "1.0.0",
                        "description": "Only in marketplace",
                        "repo_url": "https://github.com/example/only.git",
                        "pinned_sha": sha
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();

        let cache_dir = tmp.path().join("cache");

        // 1. Default local-only mode.
        let local_cli = CliArgs {
            plugins_dir: local_dir.clone(),
            plugins_dir_explicit: true,
            marketplace: None,
            cache_dir: cache_dir.clone(),
            db_path: None,
            in_memory: true,
            secret_key: "test".into(),
            using_default_dev_secret: true,
        };
        let (reg, _) = build_registry(&local_cli).await.unwrap();
        let list = reg.list(None).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "shared");
        assert_eq!(list[0].source_label, "local");

        // 2. Marketplace-only mode (excludes default plugins_dir when not explicit).
        let market_cli = CliArgs {
            plugins_dir: local_dir.clone(),
            plugins_dir_explicit: false,
            marketplace: Some(IndexSource::File(index_path.clone())),
            cache_dir: cache_dir.clone(),
            db_path: None,
            in_memory: true,
            secret_key: "test".into(),
            using_default_dev_secret: true,
        };
        let (reg, summary) = build_registry(&market_cli).await.unwrap();
        assert!(summary.contains("cache:"));
        let list = reg.list(None).await.unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|p| p.source_label == "marketplace"));

        // 3. Composite mode (local shadows marketplace on duplicate ID, preserves marketplace-only).
        let composite_cli = CliArgs {
            plugins_dir: local_dir,
            plugins_dir_explicit: true,
            marketplace: Some(IndexSource::File(index_path)),
            cache_dir: cache_dir.clone(),
            db_path: None,
            in_memory: true,
            secret_key: "test".into(),
            using_default_dev_secret: true,
        };
        let (reg, _) = build_registry(&composite_cli).await.unwrap();
        let list = reg.list(None).await.unwrap();
        assert_eq!(list.len(), 2);
        let shared = list.iter().find(|p| p.id == "shared").unwrap();
        assert_eq!(shared.source_label, "local");
        assert_eq!(shared.version.to_string(), "2.0.0");
        let market_only = list.iter().find(|p| p.id == "market_only").unwrap();
        assert_eq!(market_only.source_label, "marketplace");

        // 4. Fail-fast errors: missing explicit --plugins dir and missing marketplace file.
        let missing_plugins = CliArgs {
            plugins_dir: tmp.path().join("does-not-exist"),
            plugins_dir_explicit: true,
            marketplace: None,
            cache_dir: cache_dir.clone(),
            db_path: None,
            in_memory: true,
            secret_key: "test".into(),
            using_default_dev_secret: true,
        };
        assert!(build_registry(&missing_plugins).await.is_err());

        let missing_market = CliArgs {
            plugins_dir: PathBuf::from("examples/plugins"),
            plugins_dir_explicit: false,
            marketplace: Some(IndexSource::File(tmp.path().join("missing-index.json"))),
            cache_dir,
            db_path: None,
            in_memory: true,
            secret_key: "test".into(),
            using_default_dev_secret: true,
        };
        assert!(build_registry(&missing_market).await.is_err());
    }
}
