# malabar-core

> **Full documentation:** See the **[Malabar Wiki](https://github.com/snailsquid/malabar-core/wiki)** for the all-in-one guide ([Using Malabar](https://github.com/snailsquid/malabar-core/wiki/Using-Malabar) · [Registry & Publishing](https://github.com/snailsquid/malabar-core/wiki/Registry-and-Publishing) · [Building a Plugin](https://github.com/snailsquid/malabar-core/wiki/Building-a-Plugin) · [Plugin API Reference](https://github.com/snailsquid/malabar-core/wiki/Plugin-API-Reference) · [Self-Hosting](https://github.com/snailsquid/malabar-core/wiki/Self-Hosting)).

**malabar-core** is a hexagonal, sandboxed Rust + QuickJS command-plugin engine for cross-platform messaging (WhatsApp groups, Discord, Telegram, Slack, or custom bridges).

External platform bridges, plugin marketplaces, and hosted billing/quota policies live outside this crate behind four clean trait boundaries.

---

## Architecture

`malabar-core` is built around **4 hexagonal adapter ports** ([`src/ports.rs`](src/ports.rs)):

| Port | Responsibility | Built-in Implementations |
| :--- | :--- | :--- |
| **`PlatformAdapter`** | Normalizes inbound `RoomEvent`s & executes outbound `PlatformAction`s; advertises `PlatformCapability` flags; passes lightweight `AttachmentMeta` / `OutboundMedia` URLs (no binary blobs in Core/JS). | Interactive CLI simulator (`malabar-cli`) |
| **`RegistryAdapter`** | Discovers and loads `plugin.json` + self-contained JS plugins. | `LocalFolderRegistry` (live reload), `PreBundledRegistry` (lazy load), `MarketplaceRegistry` (JSON index + pinned-SHA Git cache + custom Git URLs), `CompositeRegistry` |
| **`PersistenceAdapter`** | Strictly room-isolated `(plugin_id, room_id)` JSON storage: room config, KV store with TTL, quoted-reply session bindings, persisted scheduler jobs, aliases, DM secret handoffs, and audit log. | `SqlitePersistence` (bundled SQLite in WAL mode), `MemoryPersistence` |
| **`PolicyAdapter`** | Zero billing logic in Core; hooks for plugin quotas, RAM/CPU sandbox limits, wildcard HTTP (`"*"`), custom Git URLs, and `!host` commands. | `AllowAllPolicy` (self-hosted default) |

### Core Execution & Dispatch Model

1. **Unified Room Model & 3-Tier RBAC:** A DM is a 1-member room where the sole user is automatically `room_admin`. Roles: `member` < `room_admin` < `host_admin`. Plugins declare `room_scope` (`any` | `group_only` | `dm_only`).
2. **3-Stage Dispatch (no bare free-text capture):**
   - **Stage 1:** Explicit `<prefix>cmd` or `<prefix>plugin:cmd` (bare collisions default to first-enabled plugin; Room Admins can remap via `!alias` and change prefix via `!prefix`).
   - **Stage 2:** Quoted-reply to a tracked bot message (`reply_to_message_id -> session_id`, supporting `onlyUserId`, `singleUse`, and TTL expiry).
   - **Stage 3:** Passive hooks (`onMessage`, `onMemberJoin`, `onMemberLeave`, `onReaction`) — only dispatched to enabled plugins that explicitly declare them.
3. **Resilience & Lifecycle:**
   - **Per-`(plugin, room)` circuit breaker:** 5 consecutive crashes/timeouts within 5 minutes auto-pauses that plugin in that room only, notifies the room once, and records an audit entry.
   - **Type-aware missed-job recovery:** On restart, overdue one-shot timers catch up once if within their grace window (default 1 hour) or drop cleanly; `cron` jobs never burst-replay and advance directly to their next future tick.
   - **Semver upgrades:** Patch/minor updates apply seamlessly; major bumps execute `plugin.migrate(ctx, fromVersion)` per enabled room or pause with a clear `!purge` reset prompt.
   - **Disable vs. Purge:** `!disable` pauses commands & jobs while preserving room data; `!purge` deletes all room-scoped config, KV store, sessions, jobs, and aliases.

---

## Quickstart (`malabar-cli`)

Try `malabar-core` locally with the interactive simulator and the bundled example plugins ([`examples/plugins/greeter`](examples/plugins/greeter) and [`examples/plugins/quickpoll`](examples/plugins/quickpoll)):

```sh
cargo run --bin malabar-cli
```

Useful flags:

```sh
cargo run --bin malabar-cli -- --memory                    # Ephemeral in-memory storage
cargo run --bin malabar-cli -- --db ./my-rooms.db          # Custom SQLite WAL file (default: .malabar-cli.db)
cargo run --bin malabar-cli -- --plugins examples/plugins  # Local plugins folder
cargo run --bin malabar-cli -- --marketplace https://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json  # Remote marketplace index (add --plugins to layer local overrides, --cache-dir to set Git cache)
```

### Sample Walkthrough

```text
# 1. Browse and enable the two example plugins
!market
!enable greeter
!enable quickpoll
!help

# 2. Configure greeter (including secret VIP token via DM handoff!)
!greet team
!config greeter greeting Howdy
!config greeter excited true
!greet team
!config greeter vip_token           # Refused in group -> issues one-time DM code
:room dm                            # Switch to DM
!secret <CODE> my-vip-passphrase    # Stored AES-256-GCM encrypted
:room group general                 # Back to group
!config greeter                     # Secret is masked as ••••
!badge                              # Plugin reads decrypted secret safely
:join Dana                          # Triggers onMemberJoin hook

# 3. Run a timed poll with quoted-reply voting & live scheduler auto-close
!poll 10 Lunch? | Ramen | Tacos | Sushi
:reply m14 1                        # Replace m14 with the poll's message ID
:user bob member
:reply m14 2
# Wait 10 seconds -> persisted scheduler auto-closes the poll and posts results!
```

Simulator meta-commands start with `:` (`:help`, `:room group <name>`, `:room dm`, `:user <name> [member|room_admin|host_admin]`, `:reply <msg_id> <text>`, `:join <name>`, `:who`, `:quit`).

---

## Chat Control Plane Commands

| Command | Role | Description |
| :--- | :--- | :--- |
| `!help [plugin]` | Anyone | Show room prefix, enabled commands, or detailed plugin help |
| `!market [query]` | Anyone | Search plugins across configured registries |
| `!enable <id>` | `room_admin` | Enable/resume plugin after scope, capability, and policy checks |
| `!disable <id>` | `room_admin` | Pause commands & scheduled jobs while preserving room data |
| `!purge <id>` | `room_admin` | Delete all room-scoped plugin config, store, sessions, jobs, and aliases |
| `!config <id> [key] [val\|--unset]` | `room_admin` | View or update room config (secrets masked `••••`; group edits trigger DM handoff) |
| `!secret <CODE> <value>` | DM only | Complete a one-time DM secret handoff |
| `!alias [cmd plugin:cmd \| remove cmd]` | `room_admin` | Resolve bare-command collisions per room |
| `!prefix [new]` | `room_admin` | View or update the room's command prefix (default `!`) |
| `!timezone [IANA_TZ]` | Anyone / `room_admin` | View the room's IANA timezone (anyone) or update it (room admins; e.g. `Asia/Jakarta`, `America/New_York`, `UTC`) and recompute active room cron schedules |
| `!host <status\|reload\|install\|upgrade\|audit>` | `host_admin` | Host registry reload, pinned-SHA custom Git install, upgrades, and audit log |

---

## Plugin Authoring Guide

Each plugin is a directory containing `plugin.json` and a single self-contained ES module JS file (zero Node/npm runtime required on the host).

### `plugin.json`

```json
{
  "id": "greeter",
  "name": "Room Greeter",
  "version": "1.0.0",
  "description": "Configurable room greeter.",
  "entry": "index.js",
  "room_scope": "any",
  "commands": [
    { "name": "greet", "description": "Greet someone", "usage": "[name]", "admin_only": false }
  ],
  "config": [
    { "key": "greeting", "type": "string", "default": "Hello", "description": "Greeting phrase" },
    { "key": "api_key", "type": "string", "secret": true, "required": false, "description": "Secret key" }
  ],
  "requires": {
    "platform": ["send_text", "reply"],
    "store": true,
    "scheduler": true,
    "http": ["api.example.com"],
    "hooks": ["on_member_join"]
  }
}
```

### JS Entry (`index.js`)

```js
export default {
  commands: {
    greet(ctx, args, argv) {
      const greeting = ctx.config.get("greeting") || "Hello";
      ctx.reply(`${greeting}, ${args || ctx.sender.name}!`);
    },
  },
  onReply(ctx, session, message) { /* quoted reply to ctx.replyAndBind */ },
  onSchedule(ctx, job) { /* fired by ctx.schedule.after / at / cron */ },
  onMemberJoin(ctx, event) { /* requires.hooks: ["on_member_join"] */ },
  migrate(ctx, fromVersion) { /* called automatically on major version upgrades */ },
};
```

### Capability-Scoped `ctx` API

APIs are exposed **only** when declared in `plugin.json` (and enforced on the Rust host boundary):

- **Always available:** `ctx.pluginId`, `ctx.roomId`, `ctx.roomKind`, `ctx.prefix`, `ctx.timezone` (room IANA timezone, default `"UTC"`), `ctx.utcOffsetMinutes` (current integer UTC offset in minutes at invocation time, e.g. `420` for `Asia/Jakarta`, `-240` for `America/New_York` in EDT), `ctx.time` (host-backed IANA/DST helpers, see below), `ctx.sender`, `ctx.message`, `ctx.config.get(key)`, `ctx.config.all()`, `ctx.log(msg)`.
- **`requires.store = true`:** `ctx.store.get(key)`, `ctx.store.set(key, val, ttlSeconds?)`, `ctx.store.delete(key)`, `ctx.store.listKeys(prefix?)`.
- **`requires.scheduler = true`:** `ctx.schedule.after(secs, name, payload?, opts?)`, `ctx.schedule.at(iso, name, payload?, opts?)` (unambiguous RFC3339 UTC/offset timestamp), `ctx.schedule.cron(expr, name, payload?)` (5-field cron evaluated in the room's configured timezone and automatically recomputed when `<prefix>timezone` changes), `ctx.schedule.cancel(jobId)`, `ctx.schedule.list()`.
- **`requires.http = [...]`:** `ctx.http.fetch(url, opts?)`, `ctx.http.get(url, headers?)`, `ctx.http.post(url, body, headers?)`.
- **`requires.platform`:** `ctx.reply(text, opts?)` (`send_text`, plus `reply` for `opts.replyTo`, `mentions` for `opts.mentions`, `media_send` for `opts.media`), `ctx.replyAndBind(text, { sessionId, onlyUserId?, singleUse?, ttlSeconds?, mentions? })` (`send_text` + `reply`, plus `mentions` if used), `ctx.react(msgId, emoji)` (`reactions`), `ctx.deleteMessage(msgId)` (`delete_message`), `ctx.sendPoll(q, opts, multi?)` (`polls`), `ctx.sendDm(userId, text)` (`dm_initiate`).

#### Room-Local Time Helpers (`ctx.time`)

Plugins run in QuickJS without a bundled JS timezone database, so `ctx.time` exposes two host-backed helpers powered by `chrono-tz`:

- **`ctx.time.toLocal(isoTimestamp?, timezone?)`** — Converts an RFC3339 instant (defaulting to current UTC time when omitted) into room-local wall-clock parts in `timezone` (defaulting to `ctx.timezone`):
  ```js
  // { year, month, day, hour, minute, second, weekday (0=Sun..6=Sat), offsetMinutes, timezone, iso }
  const now = ctx.time.toLocal();
  const local = ctx.time.toLocal("2026-07-15T12:30:00Z", "America/New_York");
  ```
- **`ctx.time.toUtc(localDateTime, timezone?)`** — Resolves a local wall-clock datetime (`"YYYY-MM-DDTHH:MM"` or `"YYYY-MM-DDTHH:MM:SS"`) in `timezone` (defaulting to `ctx.timezone`) into an RFC3339 UTC string ending in `Z` (ready for `ctx.schedule.at(...)`):
  - **DST fall-back (ambiguous time):** resolves deterministically to the **earliest** occurrence (e.g. `2026-11-01T01:30` in `America/New_York` → `"2026-11-01T05:30:00Z"`).
  - **DST spring-forward (nonexistent gap time):** throws a descriptive JS `Error` (e.g. `2026-03-08T02:30` in `America/New_York`), allowing plugins to prompt the user cleanly instead of silently shifting the time.

---

## Security Model

- **Fresh per-invocation QuickJS sandbox:** Plugins are compiled once to cached QuickJS bytecode, and every invocation executes in a brand-new `Runtime` + `Context` (~1ms overhead) — guaranteeing zero cross-room JS heap leakage. Default limits: **16 MB RAM** and **2000 ms CPU interrupt timeout** (configurable via `PolicyAdapter`).
- **SSRF-protected outbound HTTP:** Enforces declared domain allowlists (wildcard `"*"` requires `PolicyAdapter` approval and emits a warning on `!enable`), blocks loopback/RFC1918/link-local/metadata/ULA/IPv4-mapped-IPv6 on both literal IPs and DNS-resolved addresses, pins resolved IPs, re-validates redirects, and enforces a 5s timeout and 512 KB response body cap.
- **Encrypted secrets at rest:** `secret: true` config fields are refused in group chats (initiating a short-lived DM handoff), encrypted with **AES-256-GCM** using a random 96-bit nonce and AAD bound to `(room_id, plugin_id, config_key)`, and always masked as `••••` in `!config`.
- **Pinned Git supply chain:** Marketplace index entries and custom Git installs strictly require a full 40-character lowercase commit SHA (floating refs like `main` are rejected) and prevent entry path traversal.

---

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [`LICENSE`](LICENSE).
