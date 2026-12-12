use std::collections::HashMap;
use std::fmt::Write as _;

use chrono::{Duration, Utc};
use serde_json::Value;

use crate::engine::MalabarEngine;
use crate::registry::is_valid_pinned_sha;
use crate::scheduler::{format_utc_offset, resolve_timezone, utc_offset_minutes_at};
use crate::secrets::{SecretBox, mask_secret, random_bytes};
use crate::types::{
    AuditEntry, ConfigFieldSpec, ConfigFieldType, DmSecretHandoff, IncomingMessage, PlatformAction,
    PlatformCapability, Role, RoomEvent, RoomKind, RoomPluginState,
};
use crate::{CoreError, Result};

const BUILTIN_COMMANDS: &[&str] = &[
    "help", "market", "enable", "disable", "purge", "config", "alias", "prefix", "timezone",
    "host", "secret",
];

pub fn is_builtin_command(cmd: &str) -> bool {
    BUILTIN_COMMANDS.contains(&cmd)
}

pub(crate) async fn handle_control_command(
    engine: &MalabarEngine,
    event: &RoomEvent,
    msg: &IncomingMessage,
    role: Role,
    prefix: &str,
    cmd: &str,
    args: &str,
) -> Result<()> {
    let reply = match cmd {
        "help" => cmd_help(engine, event, prefix, args).await?,
        "market" => cmd_market(engine, event, prefix, args).await?,
        "enable" => cmd_enable(engine, event, role, prefix, args).await?,
        "disable" => cmd_disable(engine, event, role, prefix, args).await?,
        "purge" => cmd_purge(engine, event, role, prefix, args).await?,
        "config" => cmd_config(engine, event, msg, role, prefix, args).await?,
        "alias" => cmd_alias(engine, event, role, prefix, args).await?,
        "prefix" => cmd_prefix(engine, event, role, prefix, args).await?,
        "timezone" => cmd_timezone(engine, event, role, prefix, args).await?,
        "host" => cmd_host(engine, event, msg, role, prefix, args).await?,
        "secret" => cmd_secret(engine, event, msg, prefix, args).await?,
        _ => return Ok(()),
    };

    if !reply.is_empty() {
        engine
            .send_text_reply(&event.room, reply, Some(msg.message_id.clone()))
            .await?;
    }
    Ok(())
}

fn split_n_args(input: &str, max_parts: usize) -> Vec<&str> {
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

fn is_valid_command_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

async fn cmd_help(
    engine: &MalabarEngine,
    event: &RoomEvent,
    prefix: &str,
    args: &str,
) -> Result<String> {
    let room_id = event.room.canonical_id();
    let target = args.trim();

    if !target.is_empty() {
        let plugin = match engine.registry().load(target).await {
            Ok(p) => p,
            Err(CoreError::PluginNotFound(_)) => {
                return Ok(format!(
                    "Plugin `{target}` not found. Run `{prefix}market` to browse available plugins."
                ));
            }
            Err(e) => return Ok(format!("Could not load `{target}`: {e}")),
        };
        let m = &plugin.manifest;
        let state = engine
            .persistence()
            .get_room_plugin(&room_id, &m.id)
            .await?;
        let status = match state {
            Some(s) if s.enabled && s.paused_reason.is_none() => "enabled",
            Some(s) if s.paused_reason.is_some() => "paused",
            Some(_) => "disabled (data preserved)",
            None => "not enabled",
        };
        let mut lines = vec![
            format!("📦 {} (`{}` v{}) — {}", m.name, m.id, m.version, status),
            if m.description.is_empty() {
                "No description.".into()
            } else {
                m.description.clone()
            },
            format!("Scope: {}", m.room_scope),
        ];
        if !m.commands.is_empty() {
            lines.push("Commands:".into());
            for c in &m.commands {
                let usage = c
                    .usage
                    .as_deref()
                    .map(|u| format!(" {u}"))
                    .unwrap_or_default();
                let lock = if c.admin_only { " [admin]" } else { "" };
                lines.push(format!(
                    "  • {prefix}{}{usage}{lock} — {}",
                    c.name, c.description
                ));
            }
        }
        if !m.config.is_empty() {
            lines.push("Config keys:".into());
            for cfg in &m.config {
                let sec = if cfg.secret { " (secret)" } else { "" };
                let req = if cfg.required { " [required]" } else { "" };
                lines.push(format!("  • `{}`{sec}{req} — {}", cfg.key, cfg.description));
            }
        }
        return Ok(lines.join("\n"));
    }

    let states = engine.persistence().list_room_plugins(&room_id).await?;
    let aliases = engine.persistence().list_aliases(&room_id).await?;
    let mut lines = vec![format!("🧭 Malabar Help (room prefix: `{prefix}`)")];

    let active: Vec<_> = states.iter().filter(|s| s.enabled).collect();
    if active.is_empty() {
        lines.push(format!(
            "No plugins enabled yet. Run `{prefix}market` to discover plugins or `{prefix}enable <id>` to add one."
        ));
    } else {
        lines.push("Enabled plugins:".into());
        for st in active {
            let pause_tag = st
                .paused_reason
                .as_ref()
                .map(|r| format!(" [PAUSED: {r}]"))
                .unwrap_or_default();
            if let Ok(loaded) = engine.registry().load(&st.plugin_id).await {
                let cmds: Vec<String> = loaded
                    .manifest
                    .commands
                    .iter()
                    .map(|c| format!("{prefix}{}", c.name))
                    .collect();
                let cmd_list = if cmds.is_empty() {
                    "(hooks only)".into()
                } else {
                    cmds.join(", ")
                };
                lines.push(format!(
                    "  • `{}` (v{}){pause_tag}: {cmd_list}",
                    st.plugin_id, st.installed_version
                ));
            } else {
                lines.push(format!(
                    "  • `{}` (v{}){pause_tag} [unavailable in registry]",
                    st.plugin_id, st.installed_version
                ));
            }
        }
    }

    if !aliases.is_empty() {
        let alias_str: Vec<String> = aliases
            .iter()
            .map(|(k, v)| format!("{prefix}{k} → {v}"))
            .collect();
        lines.push(format!("Aliases: {}", alias_str.join(", ")));
    }

    lines.push(format!(
        "Core: `{prefix}help [plugin]` · `{prefix}market [q]` · `{prefix}enable <id>` · `{prefix}disable <id>` · `{prefix}config <id>` · `{prefix}alias` · `{prefix}prefix` · `{prefix}timezone` · `{prefix}purge <id>`"
    ));
    Ok(lines.join("\n"))
}

async fn cmd_market(
    engine: &MalabarEngine,
    event: &RoomEvent,
    prefix: &str,
    args: &str,
) -> Result<String> {
    let query = args.trim();
    let query_opt = if query.is_empty() { None } else { Some(query) };
    let listings = engine.registry().list(query_opt).await?;
    if listings.is_empty() {
        return Ok(match query_opt {
            Some(q) => format!("No plugins matching `{q}` found."),
            None => "No plugins are currently available in the configured registries.".into(),
        });
    }

    let room_id = event.room.canonical_id();
    let states: HashMap<String, RoomPluginState> = engine
        .persistence()
        .list_room_plugins(&room_id)
        .await?
        .into_iter()
        .map(|s| (s.plugin_id.clone(), s))
        .collect();

    let mut lines = vec![match query_opt {
        Some(q) => format!("🛒 Plugin Market — results for `{q}`:"),
        None => "🛒 Plugin Market:".into(),
    }];

    for item in listings {
        let badge = if item.verified { "✓" } else { "unverified" };
        let status = match states.get(&item.id) {
            Some(s) if s.enabled && s.paused_reason.is_none() => " [enabled]",
            Some(s) if s.paused_reason.is_some() => " [paused]",
            Some(_) => " [disabled]",
            None => "",
        };
        lines.push(format!(
            "  • `{}` v{} ({badge}, {}){status} — {}",
            item.id, item.version, item.source_label, item.description
        ));
    }
    lines.push(format!(
        "Use `{prefix}help <id>` for details or `{prefix}enable <id>` to activate."
    ));
    Ok(lines.join("\n"))
}

async fn cmd_enable(
    engine: &MalabarEngine,
    event: &RoomEvent,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can enable plugins.".into());
    }
    let plugin_id = args.trim();
    if plugin_id.is_empty() {
        return Ok(format!("Usage: `{prefix}enable <plugin_id>`"));
    }

    let loaded = match engine.registry().load(plugin_id).await {
        Ok(p) => p,
        Err(CoreError::PluginNotFound(_)) => {
            return Ok(format!(
                "❌ Plugin `{plugin_id}` was not found. Run `{prefix}market` to see available plugins."
            ));
        }
        Err(e) => return Ok(format!("❌ Failed to load `{plugin_id}`: {e}")),
    };

    if !loaded.manifest.room_scope.allows(event.room_kind) {
        let reason = match loaded.manifest.room_scope {
            crate::types::RoomScope::GroupOnly => "group chats only (cannot be enabled in a DM)",
            crate::types::RoomScope::DmOnly => "DMs only (cannot be enabled in a group chat)",
            crate::types::RoomScope::Any => "any room",
        };
        return Ok(format!(
            "❌ Cannot enable `{}` here: this plugin is scoped to {reason}.",
            loaded.manifest.id
        ));
    }

    let adapter = engine.adapter(&event.room.adapter_instance_id)?;
    let supported = adapter.capabilities();
    let missing = loaded.manifest.missing_capabilities(&supported);
    if !missing.is_empty() {
        let missing_str: Vec<String> = missing.iter().map(ToString::to_string).collect();
        return Ok(format!(
            "❌ Cannot enable `{}` on `{}`: this platform adapter does not support required capabilities: {}.",
            loaded.manifest.id,
            event.room.platform,
            missing_str.join(", ")
        ));
    }

    let room_id = event.room.canonical_id();
    let existing_plugins = engine.persistence().list_room_plugins(&room_id).await?;
    let enabled_count = existing_plugins
        .iter()
        .filter(|p| p.enabled && p.plugin_id != loaded.manifest.id)
        .count();
    let prior = existing_plugins
        .iter()
        .find(|p| p.plugin_id == loaded.manifest.id)
        .cloned();

    if let Err(e) = engine
        .policy()
        .allow_enable_plugin(&room_id, &loaded, enabled_count)
        .await
    {
        return Ok(format!("❌ Policy denied enabling `{plugin_id}`: {e}"));
    }

    let mut warnings = Vec::new();
    if loaded.manifest.requires.has_http_wildcard() {
        if let Err(e) = engine
            .policy()
            .allow_http_wildcard(&room_id, &loaded.manifest.id)
            .await
        {
            return Ok(format!(
                "❌ Cannot enable `{}`: host policy forbids wildcard HTTP (`*`): {e}",
                loaded.manifest.id
            ));
        }
        warnings.push(format!(
            "⚠️ Security notice: `{}` declares wildcard HTTP access (`*`). SSRF protection remains active, but it can contact any public domain.",
            loaded.manifest.id
        ));
    }

    if !loaded.verified {
        warnings.push(format!(
            "⚠️ `{}` is from an unverified source.",
            loaded.manifest.id
        ));
    }

    let now = Utc::now();
    let preserved_version = prior
        .as_ref()
        .map(|p| p.installed_version.clone())
        .unwrap_or_else(|| loaded.manifest.version.clone());

    let candidate_state = RoomPluginState {
        room_id: room_id.clone(),
        plugin_id: loaded.manifest.id.clone(),
        enabled: true,
        paused_reason: None,
        installed_version: preserved_version.clone(),
        enabled_at: prior.as_ref().map(|p| p.enabled_at).unwrap_or(now),
    };

    if preserved_version != loaded.manifest.version {
        let settings = engine.persistence().get_room_settings(&room_id).await?;
        let migrated = engine
            .ensure_version_synced(
                &event.room,
                event.room_kind,
                prefix,
                &settings.timezone,
                &candidate_state,
                &loaded,
            )
            .await?;
        if !migrated {
            return Ok(String::new());
        }
    } else {
        engine
            .persistence()
            .upsert_room_plugin(&candidate_state)
            .await?;
    }

    engine
        .persistence()
        .set_jobs_paused(&room_id, &loaded.manifest.id, false)
        .await?;
    engine.reset_circuit_breaker(&room_id, &loaded.manifest.id);

    engine
        .persistence()
        .append_audit(&AuditEntry {
            room_id: room_id.clone(),
            plugin_id: Some(loaded.manifest.id.clone()),
            level: "info".into(),
            event: "plugin_enabled".into(),
            detail: format!("enabled v{}", loaded.manifest.version),
            created_at: now,
        })
        .await?;

    let mut collision_notes = Vec::new();
    for other in &existing_plugins {
        if !other.enabled || other.plugin_id == loaded.manifest.id {
            continue;
        }
        if let Ok(other_loaded) = engine.registry().load(&other.plugin_id).await {
            for my_cmd in &loaded.manifest.commands {
                if other_loaded
                    .manifest
                    .commands
                    .iter()
                    .any(|c| c.name == my_cmd.name)
                {
                    collision_notes.push(format!(
                        "ℹ️ `{prefix}{}` is already claimed by `{}`. Use `{prefix}{}:{}` or run `{prefix}alias {} {}:{}`.",
                        my_cmd.name,
                        other.plugin_id,
                        loaded.manifest.id,
                        my_cmd.name,
                        my_cmd.name,
                        loaded.manifest.id,
                        my_cmd.name
                    ));
                }
            }
        }
    }

    let stored_cfg: HashMap<String, Value> = engine
        .persistence()
        .get_all_config(&room_id, &loaded.manifest.id)
        .await?
        .into_iter()
        .collect();
    let missing_cfg: Vec<String> = loaded
        .manifest
        .config
        .iter()
        .filter(|c| c.required && c.default.is_none() && !stored_cfg.contains_key(&c.key))
        .map(|c| {
            if c.secret {
                format!("`{}` (secret)", c.key)
            } else {
                format!("`{}`", c.key)
            }
        })
        .collect();

    let action_word = match prior {
        Some(p) if p.paused_reason.is_some() => "Resumed",
        Some(p) if !p.enabled => "Re-enabled",
        _ => "Enabled",
    };
    let mut lines = vec![format!(
        "✅ {action_word} `{}` (v{}).",
        loaded.manifest.id, loaded.manifest.version
    )];
    lines.extend(warnings);
    lines.extend(collision_notes);
    if !missing_cfg.is_empty() {
        lines.push(format!(
            "⚙️ Required config not set yet: {}. Configure with `{prefix}config {} <key> <value>`.",
            missing_cfg.join(", "),
            loaded.manifest.id
        ));
    }
    Ok(lines.join("\n"))
}

async fn cmd_disable(
    engine: &MalabarEngine,
    event: &RoomEvent,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can disable plugins.".into());
    }
    let plugin_id = args.trim();
    if plugin_id.is_empty() {
        return Ok(format!("Usage: `{prefix}disable <plugin_id>`"));
    }

    let room_id = event.room.canonical_id();
    let Some(mut state) = engine
        .persistence()
        .get_room_plugin(&room_id, plugin_id)
        .await?
    else {
        return Ok(format!("Plugin `{plugin_id}` is not enabled in this room."));
    };

    state.enabled = false;
    state.paused_reason = None;
    engine.persistence().upsert_room_plugin(&state).await?;
    engine
        .persistence()
        .set_jobs_paused(&room_id, plugin_id, true)
        .await?;
    engine.reset_circuit_breaker(&room_id, plugin_id);
    engine
        .persistence()
        .append_audit(&AuditEntry {
            room_id,
            plugin_id: Some(plugin_id.into()),
            level: "info".into(),
            event: "plugin_disabled".into(),
            detail: "disabled by room admin (data preserved)".into(),
            created_at: Utc::now(),
        })
        .await?;

    Ok(format!(
        "⏸️ Disabled `{plugin_id}` in this room. Commands and scheduled jobs are paused, and room data is preserved.\nRun `{prefix}enable {plugin_id}` to resume, or `{prefix}purge {plugin_id}` to erase all room data."
    ))
}

async fn cmd_purge(
    engine: &MalabarEngine,
    event: &RoomEvent,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can purge plugin data.".into());
    }
    let plugin_id = args.trim();
    if plugin_id.is_empty() {
        return Ok(format!("Usage: `{prefix}purge <plugin_id>`"));
    }

    let room_id = event.room.canonical_id();
    engine
        .persistence()
        .purge_plugin_data(&room_id, plugin_id)
        .await?;
    engine.reset_circuit_breaker(&room_id, plugin_id);
    engine
        .persistence()
        .append_audit(&AuditEntry {
            room_id,
            plugin_id: Some(plugin_id.into()),
            level: "warn".into(),
            event: "plugin_purged".into(),
            detail: "all room-scoped config, store, sessions, jobs, and aliases deleted".into(),
            created_at: Utc::now(),
        })
        .await?;

    Ok(format!(
        "🗑️ Purged `{plugin_id}` in this room (config, store, sessions, scheduled jobs, and aliases removed)."
    ))
}

async fn cmd_config(
    engine: &MalabarEngine,
    event: &RoomEvent,
    msg: &IncomingMessage,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can view or modify plugin configuration.".into());
    }
    let parts = split_n_args(args, 3);
    let plugin_id = parts.first().copied().unwrap_or("");
    if plugin_id.is_empty() {
        return Ok(format!(
            "Usage: `{prefix}config <plugin_id> [key] [value|--unset]`"
        ));
    }

    let loaded = match engine.registry().load(plugin_id).await {
        Ok(p) => p,
        Err(CoreError::PluginNotFound(_)) => {
            return Ok(format!("❌ Plugin `{plugin_id}` not found."));
        }
        Err(e) => return Ok(format!("❌ Failed to load `{plugin_id}`: {e}")),
    };

    let room_id = event.room.canonical_id();
    if parts.len() == 1 {
        if loaded.manifest.config.is_empty() {
            return Ok(format!("`{plugin_id}` has no configurable settings."));
        }
        let stored: HashMap<String, Value> = engine
            .persistence()
            .get_all_config(&room_id, plugin_id)
            .await?
            .into_iter()
            .collect();
        let mut lines = vec![format!("⚙️ Config for `{plugin_id}`:")];
        for spec in &loaded.manifest.config {
            let val_display = if spec.secret {
                mask_secret(stored.contains_key(&spec.key)).to_string()
            } else if let Some(val) = stored.get(&spec.key) {
                format_config_value(val)
            } else if let Some(def) = &spec.default {
                format!("{} (default)", format_config_value(def))
            } else {
                "(unset)".into()
            };
            let sec_tag = if spec.secret { " 🔒" } else { "" };
            lines.push(format!(
                "  • `{}`{sec_tag} = `{val_display}` — {}",
                spec.key, spec.description
            ));
        }
        lines.push(format!(
            "Update with `{prefix}config {plugin_id} <key> <value>` (or `--unset`)."
        ));
        return Ok(lines.join("\n"));
    }

    let key = parts[1];
    let Some(spec) = loaded.manifest.config.iter().find(|c| c.key == key) else {
        return Ok(format!(
            "❌ Unknown config key `{key}` for `{plugin_id}`. Run `{prefix}config {plugin_id}` to list valid keys."
        ));
    };

    let raw_value = parts.get(2).copied().unwrap_or("");
    if raw_value == "--unset" {
        engine
            .persistence()
            .delete_config(&room_id, plugin_id, key)
            .await?;
        return Ok(format!("✅ Unset `{plugin_id}.{key}`."));
    }

    if spec.secret {
        if event.room_kind == RoomKind::Group {
            let room_plugin = engine
                .persistence()
                .get_room_plugin(&room_id, plugin_id)
                .await?;
            if !room_plugin.is_some_and(|s| s.enabled) {
                let leak_warning = if !raw_value.is_empty() {
                    "⚠️ Never post secrets in a group chat — please delete your message above!\n"
                } else {
                    ""
                };
                return Ok(format!(
                    "{leak_warning}❌ Enable `{plugin_id}` in this room first (`{prefix}enable {plugin_id}`) before configuring secret `{key}`."
                ));
            }
            let code = generate_handoff_code()?;
            let handoff = DmSecretHandoff {
                code: code.clone(),
                room_id: room_id.clone(),
                plugin_id: plugin_id.to_string(),
                config_key: key.to_string(),
                user_id: msg.sender.user_id.clone(),
                adapter_instance_id: event.room.adapter_instance_id.clone(),
                platform: event.room.platform.clone(),
                expires_at: Utc::now() + Duration::minutes(10),
            };
            engine.persistence().create_secret_handoff(&handoff).await?;

            let dm_sent = if let Ok(adapter) = engine.adapter(&event.room.adapter_instance_id)
                && adapter
                    .capabilities()
                    .contains(&PlatformCapability::DmInitiate)
            {
                let dm_text = format!(
                    "🔒 Secret config handoff for `{plugin_id}.{key}` (expires in 10 min).\nReply here with:\n`.secret {code} <your-secret-value>`"
                );
                adapter
                    .execute(PlatformAction::SendDm {
                        adapter_instance_id: event.room.adapter_instance_id.clone(),
                        platform: event.room.platform.clone(),
                        user_id: msg.sender.user_id.clone(),
                        text: dm_text,
                    })
                    .await
                    .is_ok()
            } else {
                false
            };

            let leak_warning = if !raw_value.is_empty() {
                "⚠️ Never post secrets in a group chat — I ignored the value you typed. Please delete your message above!\n"
            } else {
                ""
            };
            let handoff_hint = if dm_sent {
                "I sent you a DM with a one-time setup code (valid for 10 minutes).".to_string()
            } else {
                format!(
                    "Open a DM with me and send `.secret {code} <your-secret-value>` (valid for 10 minutes)."
                )
            };
            return Ok(format!(
                "{leak_warning}🔒 `{plugin_id}.{key}` is a secret and cannot be set in a group chat.\n{handoff_hint}"
            ));
        }

        if raw_value.is_empty() {
            return Ok(format!(
                "Usage in DM: `{prefix}config {plugin_id} {key} <value>`"
            ));
        }
        let parsed = match parse_config_value(spec, raw_value) {
            Ok(v) => v,
            Err(e) => return Ok(format!("❌ {e}")),
        };
        let encrypted = engine
            .secrets()
            .encrypt_value(&room_id, plugin_id, key, &parsed)?;
        engine
            .persistence()
            .set_config(&room_id, plugin_id, key, encrypted)
            .await?;
        return Ok(format!(
            "🔒 Saved encrypted secret `{plugin_id}.{key}` = `••••`."
        ));
    }

    if raw_value.is_empty() {
        return Ok(format!(
            "Usage: `{prefix}config {plugin_id} {key} <value>` (or `--unset`)"
        ));
    }

    let parsed = match parse_config_value(spec, raw_value) {
        Ok(v) => v,
        Err(e) => return Ok(format!("❌ {e}")),
    };
    engine
        .persistence()
        .set_config(&room_id, plugin_id, key, parsed.clone())
        .await?;
    Ok(format!(
        "✅ Updated `{plugin_id}.{key}` = `{}`.",
        format_config_value(&parsed)
    ))
}

async fn cmd_secret(
    engine: &MalabarEngine,
    event: &RoomEvent,
    msg: &IncomingMessage,
    prefix: &str,
    args: &str,
) -> Result<String> {
    if event.room_kind != RoomKind::Dm {
        return Ok(
            "⚠️ Never use `.secret` in a group chat — please delete your message and send it to me in a DM."
                .into(),
        );
    }
    let parts = split_n_args(args, 2);
    if parts.len() < 2 {
        return Ok(format!("Usage: `{prefix}secret <CODE> <value>`"));
    }
    let code = parts[0].to_ascii_uppercase();
    let secret_val = parts[1];
    let now = Utc::now();

    let Some(handoff) = engine
        .persistence()
        .get_secret_handoff(
            &code,
            &msg.sender.user_id,
            &event.room.adapter_instance_id,
            &event.room.platform,
            now,
        )
        .await?
    else {
        return Ok(
            "❌ Invalid, expired, or unauthorized handoff code. Re-run `.config <plugin> <key>` in the group to get a fresh code."
                .into(),
        );
    };

    let room_plugin = engine
        .persistence()
        .get_room_plugin(&handoff.room_id, &handoff.plugin_id)
        .await?;
    if !room_plugin.is_some_and(|s| s.enabled) {
        let _ = engine
            .persistence()
            .consume_secret_handoff(
                &code,
                &msg.sender.user_id,
                &event.room.adapter_instance_id,
                &event.room.platform,
                now,
            )
            .await;
        return Ok(format!(
            "❌ Plugin `{}` is no longer enabled in that room.",
            handoff.plugin_id
        ));
    }

    let loaded = match engine.registry().load(&handoff.plugin_id).await {
        Ok(p) => p,
        Err(e) => return Ok(format!("❌ Failed to load `{}`: {e}", handoff.plugin_id)),
    };
    let Some(spec) = loaded
        .manifest
        .config
        .iter()
        .find(|c| c.key == handoff.config_key)
    else {
        return Ok(format!(
            "❌ Config key `{}` no longer exists on `{}`.",
            handoff.config_key, handoff.plugin_id
        ));
    };

    let parsed = match parse_config_value(spec, secret_val) {
        Ok(v) => v,
        Err(e) => {
            return Ok(format!(
                "❌ {e}. Your handoff code is still valid — fix the value and retry."
            ));
        }
    };

    let Some(consumed) = engine
        .persistence()
        .consume_secret_handoff(
            &code,
            &msg.sender.user_id,
            &event.room.adapter_instance_id,
            &event.room.platform,
            now,
        )
        .await?
    else {
        return Ok("❌ Handoff code was already used or expired.".into());
    };

    let encrypted = engine.secrets().encrypt_value(
        &consumed.room_id,
        &consumed.plugin_id,
        &consumed.config_key,
        &parsed,
    )?;
    engine
        .persistence()
        .set_config(
            &consumed.room_id,
            &consumed.plugin_id,
            &consumed.config_key,
            encrypted,
        )
        .await?;
    engine
        .persistence()
        .append_audit(&AuditEntry {
            room_id: consumed.room_id.clone(),
            plugin_id: Some(consumed.plugin_id.clone()),
            level: "info".into(),
            event: "secret_updated".into(),
            detail: format!("secret '{}' updated via DM handoff", consumed.config_key),
            created_at: Utc::now(),
        })
        .await?;

    Ok(format!(
        "🔒 Secret `{}.{}` saved (AES-256-GCM encrypted, displayed as `••••`). You can return to the group chat.",
        consumed.plugin_id, consumed.config_key
    ))
}

async fn cmd_alias(
    engine: &MalabarEngine,
    event: &RoomEvent,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    let room_id = event.room.canonical_id();
    let trimmed = args.trim();
    if trimmed.is_empty() || trimmed == "list" {
        let aliases = engine.persistence().list_aliases(&room_id).await?;
        if aliases.is_empty() {
            return Ok(format!(
                "No custom aliases set. Remap collisions with `{prefix}alias <cmd> <plugin:cmd>`."
            ));
        }
        let mut lines = vec!["🔀 Room command aliases:".to_string()];
        for (bare, target) in aliases {
            lines.push(format!("  • `{prefix}{bare}` → `{target}`"));
        }
        return Ok(lines.join("\n"));
    }

    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can modify command aliases.".into());
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 2 && (parts[0] == "remove" || parts[0] == "rm" || parts[0] == "delete") {
        let bare = parts[1]
            .strip_prefix(prefix)
            .unwrap_or(parts[1])
            .to_ascii_lowercase();
        if !is_valid_command_name(&bare) {
            return Ok(format!(
                "❌ Invalid alias name `{bare}` (use 1–32 lowercase letters, digits, `-`, or `_`)."
            ));
        }
        engine.persistence().delete_alias(&room_id, &bare).await?;
        return Ok(format!("✅ Removed alias `{prefix}{bare}`."));
    }

    if parts.len() != 2 {
        return Ok(format!(
            "Usage: `{prefix}alias <cmd> <plugin:cmd>` or `{prefix}alias remove <cmd>`"
        ));
    }

    let bare = parts[0]
        .strip_prefix(prefix)
        .unwrap_or(parts[0])
        .to_ascii_lowercase();
    let target = parts[1]
        .strip_prefix(prefix)
        .unwrap_or(parts[1])
        .to_ascii_lowercase();
    if !is_valid_command_name(&bare) {
        return Ok(format!(
            "❌ Invalid alias name `{bare}` (use 1–32 lowercase letters, digits, `-`, or `_`)."
        ));
    }
    if is_builtin_command(&bare) {
        return Ok(format!(
            "❌ Cannot alias built-in command `{prefix}{bare}`."
        ));
    }
    let Some((plugin_id, cmd_name)) = target.split_once(':') else {
        return Ok(format!(
            "❌ Alias target must be `<plugin>:<cmd>` (e.g. `{prefix}alias roll dice:roll`)."
        ));
    };

    let state = engine
        .persistence()
        .get_room_plugin(&room_id, plugin_id)
        .await?;
    if !state.is_some_and(|s| s.enabled) {
        return Ok(format!(
            "❌ Plugin `{plugin_id}` is not enabled in this room."
        ));
    }
    let loaded = engine.registry().load(plugin_id).await?;
    if !loaded.manifest.commands.iter().any(|c| c.name == cmd_name) {
        return Ok(format!(
            "❌ Plugin `{plugin_id}` does not have a command named `{cmd_name}`."
        ));
    }

    engine
        .persistence()
        .set_alias(&room_id, &bare, &format!("{plugin_id}:{cmd_name}"))
        .await?;
    Ok(format!(
        "✅ Aliased `{prefix}{bare}` → `{plugin_id}:{cmd_name}`."
    ))
}

async fn cmd_prefix(
    engine: &MalabarEngine,
    event: &RoomEvent,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    let new_prefix = args.trim();
    if new_prefix.is_empty() {
        return Ok(format!(
            "Current room command prefix is `{prefix}`. Change it with `{prefix}prefix <new_prefix>`."
        ));
    }
    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can change the room command prefix.".into());
    }
    if new_prefix.chars().count() > 3 || new_prefix.chars().any(char::is_whitespace) {
        return Ok(
            "❌ Prefix must be 1–3 non-whitespace characters (e.g. `.`, `!`, `/`, `?`).".into(),
        );
    }
    let room_id = event.room.canonical_id();
    engine
        .persistence()
        .set_room_prefix(&room_id, new_prefix)
        .await?;
    Ok(format!(
        "✅ Room command prefix updated to `{new_prefix}` (try `{new_prefix}help`)."
    ))
}

async fn cmd_timezone(
    engine: &MalabarEngine,
    event: &RoomEvent,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    let room_id = event.room.canonical_id();
    let parts: Vec<&str> = args.split_whitespace().collect();
    if parts.is_empty() {
        let settings = engine.persistence().get_room_settings(&room_id).await?;
        let tz = resolve_timezone(&settings.timezone);
        let offset = format_utc_offset(utc_offset_minutes_at(tz, Utc::now()));
        return Ok(format!(
            "Current room timezone is `{}` ({offset}). Change it with `{prefix}timezone <IANA_TZ>` (e.g. `{prefix}timezone Asia/Jakarta`).",
            tz.name()
        ));
    }
    if role < Role::RoomAdmin {
        return Ok("🔒 Only Room Admins can change the room timezone.".into());
    }
    if parts.len() > 1 {
        return Ok(format!(
            "Usage: `{prefix}timezone [IANA_TZ]` (e.g. `{prefix}timezone Asia/Jakarta`, `{prefix}timezone America/New_York`, `{prefix}timezone UTC`)."
        ));
    }

    let raw_tz = parts[0];
    let Ok(tz) = raw_tz.parse::<chrono_tz::Tz>() else {
        return Ok(format!(
            "❌ Invalid IANA timezone `{raw_tz}`. Use a valid IANA name such as `UTC`, `Asia/Jakarta`, or `America/New_York`."
        ));
    };

    let canonical = tz.name();
    engine
        .persistence()
        .set_room_timezone(&room_id, canonical)
        .await?;
    let now = Utc::now();
    let recomputed = engine.recompute_room_cron_jobs(&room_id, tz, now).await?;
    engine
        .persistence()
        .append_audit(&AuditEntry {
            room_id,
            plugin_id: None,
            level: "info".into(),
            event: "room_timezone_updated".into(),
            detail: format!(
                "timezone set to '{canonical}' (recomputed {recomputed} active cron job(s))"
            ),
            created_at: now,
        })
        .await?;

    let offset = format_utc_offset(utc_offset_minutes_at(tz, now));
    let job_note = match recomputed {
        0 => String::new(),
        1 => " Recomputed 1 active cron schedule.".into(),
        n => format!(" Recomputed {n} active cron schedules."),
    };
    Ok(format!(
        "✅ Room timezone updated to `{canonical}` ({offset}).{job_note}"
    ))
}

async fn cmd_host(
    engine: &MalabarEngine,
    event: &RoomEvent,
    msg: &IncomingMessage,
    role: Role,
    prefix: &str,
    args: &str,
) -> Result<String> {
    if role < Role::HostAdmin {
        return Ok("🔒 Only Host Admins can run host management commands.".into());
    }

    let parts: Vec<&str> = args.split_whitespace().collect();
    let sub = parts.first().copied().unwrap_or("");
    if sub.is_empty() {
        return Ok(format!(
            "Host commands: `{prefix}host status` · `{prefix}host reload` · `{prefix}host install <repo_url> <pinned_sha>` · `{prefix}host upgrade <plugin_id>` · `{prefix}host audit [limit]`"
        ));
    }

    if let Err(e) = engine
        .policy()
        .allow_host_command(&msg.sender.user_id, sub)
        .await
    {
        return Ok(format!("❌ Host command `{sub}` denied by policy: {e}"));
    }

    match sub {
        "status" => {
            let all_states = engine.persistence().list_all_room_plugins().await?;
            let listings = engine.registry().list(None).await?;
            let enabled_total = all_states.iter().filter(|s| s.enabled).count();
            let paused_total = all_states
                .iter()
                .filter(|s| s.paused_reason.is_some())
                .count();
            Ok(format!(
                "🖥️ Host Status:\n  • Registry plugins: {}\n  • Active room-plugin bindings: {enabled_total} ({paused_total} paused)\n  • Registered platform adapters: {}",
                listings.len(),
                engine.adapter_count()
            ))
        }
        "reload" => {
            engine.registry().reload().await?;
            engine.runtime().clear_cache();
            let report = engine.check_all_upgrades().await?;
            let mut msg_out =
                "🔄 Reloaded registries and cleared QuickJS bytecode cache.".to_string();
            if !report.is_empty() {
                msg_out.push('\n');
                msg_out.push_str(&report.join("\n"));
            }
            Ok(msg_out)
        }
        "upgrade" => {
            let Some(plugin_id) = parts.get(1) else {
                return Ok(format!("Usage: `{prefix}host upgrade <plugin_id>`"));
            };
            engine.registry().reload().await?;
            engine.runtime().clear_cache();
            let report = engine.check_upgrades_for_plugin(plugin_id).await?;
            if report.is_empty() {
                Ok(format!(
                    "✅ `{plugin_id}` is already up to date in all rooms."
                ))
            } else {
                Ok(report.join("\n"))
            }
        }
        "install" => {
            if parts.len() < 3 {
                return Ok(format!(
                    "Usage: `{prefix}host install <repo_url> <40-char-pinned-sha>`"
                ));
            }
            let repo_url = parts[1];
            let sha = parts[2];
            if !is_valid_pinned_sha(sha) {
                return Ok(
                    "❌ Custom Git installs require a full 40-character lowercase commit SHA (floating branches like `main` are rejected)."
                        .into(),
                );
            }
            if let Err(e) = engine
                .policy()
                .allow_custom_git_install(&msg.sender.user_id, repo_url)
                .await
            {
                return Ok(format!("❌ Policy denied custom Git install: {e}"));
            }
            match engine.registry().install_custom_git(repo_url, sha).await {
                Ok(loaded) => Ok(format!(
                    "✅ Installed custom plugin `{}` v{} (pinned `{}`, unverified). Enable in rooms with `{prefix}enable {}`.",
                    loaded.manifest.id,
                    loaded.manifest.version,
                    &sha[..8],
                    loaded.manifest.id
                )),
                Err(e) => Ok(format!("❌ Custom Git install failed: {e}")),
            }
        }
        "audit" => {
            let limit = parts
                .get(1)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10)
                .min(50);
            let room_id = event.room.canonical_id();
            let entries = engine.persistence().recent_audit(&room_id, limit).await?;
            if entries.is_empty() {
                return Ok("No audit entries for this room yet.".into());
            }
            let mut lines = vec![format!("📋 Recent audit log (last {}):", entries.len())];
            for e in entries {
                let plug = e.plugin_id.as_deref().unwrap_or("core");
                lines.push(format!(
                    "  • [{}] `{}` {} — {}",
                    e.level, plug, e.event, e.detail
                ));
            }
            Ok(lines.join("\n"))
        }
        other => Ok(format!(
            "Unknown host subcommand `{other}`. Try `{prefix}host` for options."
        )),
    }
}

fn parse_config_value(spec: &ConfigFieldSpec, raw: &str) -> Result<Value> {
    match spec.field_type {
        ConfigFieldType::String => Ok(Value::String(raw.to_string())),
        ConfigFieldType::Number => {
            if let Ok(i) = raw.parse::<i64>() {
                Ok(Value::Number(i.into()))
            } else if let Ok(f) = raw.parse::<f64>()
                && let Some(num) = serde_json::Number::from_f64(f)
            {
                Ok(Value::Number(num))
            } else if spec.secret {
                Err(CoreError::InvalidConfig(format!(
                    "config key '{}' expects a number",
                    spec.key
                )))
            } else {
                Err(CoreError::InvalidConfig(format!(
                    "config key '{}' expects a number, got '{raw}'",
                    spec.key
                )))
            }
        }
        ConfigFieldType::Boolean => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Value::Bool(true)),
            "false" | "0" | "no" | "off" => Ok(Value::Bool(false)),
            _ if spec.secret => Err(CoreError::InvalidConfig(format!(
                "config key '{}' expects a boolean (true/false)",
                spec.key
            ))),
            _ => Err(CoreError::InvalidConfig(format!(
                "config key '{}' expects a boolean (true/false), got '{raw}'",
                spec.key
            ))),
        },
    }
}

fn format_config_value(val: &Value) -> String {
    if SecretBox::is_encrypted_value(val) {
        return "••••".into();
    }
    match val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn generate_handoff_code() -> Result<String> {
    let bytes = random_bytes::<16>()?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut out, "{b:02X}");
    }
    Ok(out)
}
