use std::collections::HashSet;
use std::path::{Component, Path};

use chrono::{DateTime, Utc};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RoomKey {
    pub adapter_instance_id: String,
    pub platform: String,
    pub remote_room_id: String,
}

impl RoomKey {
    pub fn new(
        adapter_instance_id: impl Into<String>,
        platform: impl Into<String>,
        remote_room_id: impl Into<String>,
    ) -> Self {
        Self {
            adapter_instance_id: adapter_instance_id.into(),
            platform: platform.into(),
            remote_room_id: remote_room_id.into(),
        }
    }

    pub fn canonical_id(&self) -> String {
        serde_json::to_string(&(
            &self.adapter_instance_id,
            &self.platform,
            &self.remote_room_id,
        ))
        .expect("tuple of strings always serializes")
    }

    pub fn from_canonical_id(id: &str) -> Option<Self> {
        let (adapter_instance_id, platform, remote_room_id): (String, String, String) =
            serde_json::from_str(id).ok()?;
        Some(Self {
            adapter_instance_id,
            platform,
            remote_room_id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomKind {
    Group,
    Dm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Member,
    RoomAdmin,
    HostAdmin,
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Role::Member => "member",
            Role::RoomAdmin => "room_admin",
            Role::HostAdmin => "host_admin",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sender {
    pub user_id: String,
    pub display_name: Option<String>,
    pub is_platform_admin: bool,
}

pub const DEFAULT_ROOM_TIMEZONE: &str = "UTC";

fn default_room_timezone() -> String {
    DEFAULT_ROOM_TIMEZONE.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomSettings {
    pub prefix: String,
    #[serde(default)]
    pub room_kind: Option<RoomKind>,
    #[serde(default = "default_room_timezone")]
    pub timezone: String,
}

impl Default for RoomSettings {
    fn default() -> Self {
        Self {
            prefix: "!".to_string(),
            room_kind: None,
            timezone: DEFAULT_ROOM_TIMEZONE.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformCapability {
    SendText,
    Reply,
    Mentions,
    Reactions,
    Polls,
    MediaReceive,
    MediaSend,
    DeleteMessage,
    EditMessage,
    GroupModeration,
    DmInitiate,
}

impl std::fmt::Display for PlatformCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            PlatformCapability::SendText => "send_text",
            PlatformCapability::Reply => "reply",
            PlatformCapability::Mentions => "mentions",
            PlatformCapability::Reactions => "reactions",
            PlatformCapability::Polls => "polls",
            PlatformCapability::MediaReceive => "media_receive",
            PlatformCapability::MediaSend => "media_send",
            PlatformCapability::DeleteMessage => "delete_message",
            PlatformCapability::EditMessage => "edit_message",
            PlatformCapability::GroupModeration => "group_moderation",
            PlatformCapability::DmInitiate => "dm_initiate",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    Image,
    Audio,
    Video,
    Document,
    Sticker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub kind: AttachmentKind,
    pub mime_type: Option<String>,
    pub filename: Option<String>,
    pub size_bytes: Option<u64>,
    pub url: Option<String>,
    pub platform_media_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingMessage {
    pub message_id: String,
    pub sender: Sender,
    pub text: String,
    pub reply_to_message_id: Option<String>,
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<AttachmentMeta>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoomEventKind {
    Message(IncomingMessage),
    MemberJoin {
        user_id: String,
        display_name: Option<String>,
        timestamp: DateTime<Utc>,
    },
    MemberLeave {
        user_id: String,
        display_name: Option<String>,
        timestamp: DateTime<Utc>,
    },
    Reaction {
        message_id: String,
        sender: Sender,
        emoji: String,
        timestamp: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomEvent {
    pub room: RoomKey,
    pub room_kind: RoomKind,
    pub kind: RoomEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMedia {
    pub kind: AttachmentKind,
    pub url: String,
    pub filename: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PlatformAction {
    SendMessage {
        room: RoomKey,
        text: String,
        reply_to_message_id: Option<String>,
        #[serde(default)]
        mentions: Vec<String>,
        media: Option<OutboundMedia>,
    },
    SendDm {
        adapter_instance_id: String,
        platform: String,
        user_id: String,
        text: String,
    },
    React {
        room: RoomKey,
        message_id: String,
        emoji: String,
    },
    DeleteMessage {
        room: RoomKey,
        message_id: String,
    },
    SendPoll {
        room: RoomKey,
        question: String,
        options: Vec<String>,
        allow_multiple: bool,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceipt {
    pub message_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomScope {
    #[default]
    Any,
    GroupOnly,
    DmOnly,
}

impl RoomScope {
    pub fn allows(self, kind: RoomKind) -> bool {
        matches!(
            (self, kind),
            (RoomScope::Any, _)
                | (RoomScope::GroupOnly, RoomKind::Group)
                | (RoomScope::DmOnly, RoomKind::Dm)
        )
    }
}

impl std::fmt::Display for RoomScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            RoomScope::Any => "any",
            RoomScope::GroupOnly => "group_only",
            RoomScope::DmOnly => "dm_only",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    OnMessage,
    OnMemberJoin,
    OnMemberLeave,
    OnReaction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFieldType {
    String,
    Number,
    Boolean,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigFieldSpec {
    pub key: String,
    #[serde(rename = "type")]
    pub field_type: ConfigFieldType,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
    #[serde(default)]
    pub default: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub admin_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequires {
    #[serde(default)]
    pub platform: Vec<PlatformCapability>,
    #[serde(default)]
    pub store: bool,
    #[serde(default)]
    pub scheduler: bool,
    #[serde(default)]
    pub http: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<HookKind>,
}

impl PluginRequires {
    pub fn has_http_wildcard(&self) -> bool {
        self.http.iter().any(|h| h == "*")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: Version,
    #[serde(default)]
    pub description: String,
    pub entry: String,
    #[serde(default)]
    pub room_scope: RoomScope,
    #[serde(default)]
    pub commands: Vec<CommandSpec>,
    #[serde(default)]
    pub config: Vec<ConfigFieldSpec>,
    #[serde(default)]
    pub requires: PluginRequires,
}

impl PluginManifest {
    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() || self.id.len() > 32 {
            return Err(CoreError::InvalidManifest(
                "id must be 1..=32 characters".into(),
            ));
        }
        if !self
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(CoreError::InvalidManifest(format!(
                "invalid plugin id '{}': use lowercase a-z, 0-9, -, _",
                self.id
            )));
        }
        validate_relative_entry_path(&self.entry)?;
        let mut seen_cmds = HashSet::new();
        for cmd in &self.commands {
            if cmd.name.is_empty()
                || !cmd
                    .name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
            {
                return Err(CoreError::InvalidManifest(format!(
                    "invalid command name '{}'",
                    cmd.name
                )));
            }
            if !seen_cmds.insert(&cmd.name) {
                return Err(CoreError::InvalidManifest(format!(
                    "duplicate command '{}'",
                    cmd.name
                )));
            }
        }
        let mut seen_cfg = HashSet::new();
        for cfg in &self.config {
            if cfg.key.is_empty() || !seen_cfg.insert(&cfg.key) {
                return Err(CoreError::InvalidManifest(format!(
                    "invalid or duplicate config key '{}'",
                    cfg.key
                )));
            }
            if cfg.secret && cfg.default.is_some() {
                return Err(CoreError::InvalidManifest(format!(
                    "secret config field '{}' must not specify a plaintext default",
                    cfg.key
                )));
            }
        }
        Ok(())
    }

    pub fn missing_capabilities(
        &self,
        supported: &HashSet<PlatformCapability>,
    ) -> Vec<PlatformCapability> {
        self.requires
            .platform
            .iter()
            .copied()
            .filter(|c| !supported.contains(c))
            .collect()
    }
}

fn validate_relative_entry_path(entry: &str) -> Result<()> {
    if entry.is_empty() || entry.contains('\\') || entry.contains('\0') {
        return Err(CoreError::InvalidManifest(format!(
            "invalid entry path '{entry}': must be a relative path inside the plugin directory"
        )));
    }
    let path = Path::new(entry);
    if path.is_absolute() {
        return Err(CoreError::InvalidManifest(format!(
            "invalid entry path '{entry}': absolute paths are not allowed"
        )));
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::InvalidManifest(format!(
                    "invalid entry path '{entry}': path traversal is not allowed"
                )));
            }
        }
    }
    if !has_normal {
        return Err(CoreError::InvalidManifest(format!(
            "invalid entry path '{entry}': must reference a file"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginListing {
    pub id: String,
    pub name: String,
    pub version: Version,
    pub description: String,
    pub verified: bool,
    pub source_label: String,
    #[serde(default)]
    pub categories: Vec<String>,
    pub repo_url: Option<String>,
    pub pinned_sha: Option<String>,
    pub manifest: Option<PluginManifest>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadedPlugin {
    pub manifest: PluginManifest,
    pub source_js: String,
    pub verified: bool,
    pub pinned_sha: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomPluginState {
    pub room_id: String,
    pub plugin_id: String,
    pub enabled: bool,
    pub paused_reason: Option<String>,
    pub installed_version: Version,
    pub enabled_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplySession {
    pub message_id: String,
    pub room_id: String,
    pub plugin_id: String,
    pub session_id: String,
    pub only_user_id: Option<String>,
    pub single_use: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobSchedule {
    OneShot {
        run_at: DateTime<Utc>,
        max_delay_secs: Option<u64>,
    },
    Cron {
        expr: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduledJob {
    pub job_id: String,
    pub room_id: String,
    pub plugin_id: String,
    pub name: String,
    pub payload: serde_json::Value,
    pub schedule: JobSchedule,
    pub next_run_at: DateTime<Utc>,
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmSecretHandoff {
    pub code: String,
    pub room_id: String,
    pub plugin_id: String,
    pub config_key: String,
    pub user_id: String,
    pub adapter_instance_id: String,
    pub platform: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub room_id: String,
    pub plugin_id: Option<String>,
    pub level: String,
    pub event: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub memory_bytes: usize,
    pub timeout_ms: u64,
    pub http_timeout_ms: u64,
    pub http_max_bytes: usize,
    pub max_wall_clock_ms: u64,
    pub max_http_requests: usize,
    pub max_outbound_actions: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 16 * 1024 * 1024,
            timeout_ms: 2_000,
            http_timeout_ms: 5_000,
            http_max_bytes: 512 * 1024,
            max_wall_clock_ms: 15_000,
            max_http_requests: 5,
            max_outbound_actions: 10,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_key_roundtrips_with_special_chars() {
        let key = RoomKey::new("wa:1", "whatsapp", "12036302:foo@g.us");
        let canonical = key.canonical_id();
        assert_eq!(RoomKey::from_canonical_id(&canonical), Some(key));
    }

    #[test]
    fn manifest_rejects_path_traversal_and_bad_id_but_allows_double_dots_in_filename() {
        let mut m = PluginManifest {
            id: "bad/id".into(),
            name: "Bad".into(),
            version: Version::new(1, 0, 0),
            description: String::new(),
            entry: "index.js".into(),
            room_scope: RoomScope::Any,
            commands: vec![],
            config: vec![],
            requires: PluginRequires::default(),
        };
        assert!(m.validate().is_err());

        m.id = "good_id".into();
        m.entry = "../escape.js".into();
        assert!(m.validate().is_err());

        m.entry = "dist/a..b.js".into();
        assert!(m.validate().is_ok());

        m.entry = "dist/index.js".into();
        assert!(m.validate().is_ok());
    }

    #[test]
    fn room_settings_deserializes_legacy_payload_without_timezone_as_utc() {
        let legacy: RoomSettings =
            serde_json::from_str(r#"{"prefix":"/","room_kind":"group"}"#).unwrap();
        assert_eq!(legacy.prefix, "/");
        assert_eq!(legacy.room_kind, Some(RoomKind::Group));
        assert_eq!(legacy.timezone, DEFAULT_ROOM_TIMEZONE);
    }
}
