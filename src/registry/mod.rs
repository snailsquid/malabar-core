use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::Command;
use url::Url;

use crate::http_guard::{
    HttpGuard, HttpRequest, is_blocked_hostname, is_blocked_ip, validate_and_resolve_url,
};
use crate::ports::RegistryAdapter;
use crate::types::{ConfigFieldType, LoadedPlugin, PluginListing, PluginManifest, SandboxLimits};
use crate::{CoreError, Result};

const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_ENTRY_JS_BYTES: u64 = 2 * 1024 * 1024;
const MAX_INDEX_JSON_BYTES: usize = 2 * 1024 * 1024;
const GIT_TIMEOUT_SECS: u64 = 30;
const CUSTOM_INSTALLS_FILE: &str = "custom_installs.json";

pub fn is_valid_pinned_sha(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_safe_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.trim().is_empty() || rel.contains('\\') || rel.contains('\0') {
        return Err(CoreError::InvalidManifest(
            "path must be a non-empty relative path".into(),
        ));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(CoreError::InvalidManifest(format!(
            "absolute path not allowed: '{rel}'"
        )));
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::InvalidManifest(format!(
                    "path traversal not allowed: '{rel}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(CoreError::InvalidManifest(format!(
            "invalid relative path: '{rel}'"
        )));
    }
    Ok(clean)
}

pub fn parse_and_validate_manifest(raw_json: &str) -> Result<PluginManifest> {
    let manifest: PluginManifest = serde_json::from_str(raw_json)
        .map_err(|e| CoreError::InvalidManifest(format!("JSON parse error: {e}")))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

pub fn validate_manifest(manifest: &PluginManifest) -> Result<()> {
    manifest.validate()?;
    validate_safe_relative_path(&manifest.entry)?;

    for cfg in &manifest.config {
        if !cfg
            .key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        {
            return Err(CoreError::InvalidManifest(format!(
                "invalid config key '{}': use lowercase a-z, 0-9, _, -",
                cfg.key
            )));
        }
        if cfg.secret && cfg.default.is_some() {
            return Err(CoreError::InvalidManifest(format!(
                "secret config field '{}' must not specify a plaintext default",
                cfg.key
            )));
        }
        if let Some(default_val) = &cfg.default {
            let type_ok = match cfg.field_type {
                ConfigFieldType::String => default_val.is_string(),
                ConfigFieldType::Number => default_val.is_number(),
                ConfigFieldType::Boolean => default_val.is_boolean(),
            };
            if !type_ok {
                return Err(CoreError::InvalidManifest(format!(
                    "default value for config key '{}' does not match declared type {:?}",
                    cfg.key, cfg.field_type
                )));
            }
        }
    }

    for domain in &manifest.requires.http {
        validate_http_domain_pattern(domain)?;
    }

    Ok(())
}

pub fn validate_http_domain_pattern(domain: &str) -> Result<()> {
    let trimmed = domain.trim();
    if trimmed == "*" {
        return Ok(());
    }
    if trimmed.is_empty()
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
    {
        return Err(CoreError::InvalidManifest(format!(
            "invalid http domain requirement '{domain}'"
        )));
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || !rest.contains('.') {
            return Err(CoreError::InvalidManifest(format!(
                "invalid wildcard http domain requirement '{domain}'"
            )));
        }
        rest
    } else if trimmed.contains('*') {
        return Err(CoreError::InvalidManifest(format!(
            "invalid wildcard http domain requirement '{domain}'"
        )));
    } else {
        trimmed
    };

    let host_lc = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host_lc.is_empty() || is_blocked_hostname(&host_lc) {
        return Err(CoreError::InvalidManifest(format!(
            "blocked or empty http domain requirement '{domain}'"
        )));
    }
    if let Ok(ip) = host_lc.parse::<std::net::IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err(CoreError::InvalidManifest(format!(
            "blocked IP in http domain requirement '{domain}'"
        )));
    }
    for label in host_lc.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(CoreError::InvalidManifest(format!(
                "invalid hostname label in http domain requirement '{domain}'"
            )));
        }
    }
    Ok(())
}

fn read_bounded_utf8(path: &Path, max_bytes: u64, label: &str) -> Result<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        CoreError::Registry(format!("failed to stat {label} '{}': {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(CoreError::InvalidManifest(format!(
            "{label} '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(CoreError::InvalidManifest(format!(
            "{label} '{}' exceeds {max_bytes} byte limit ({} bytes)",
            path.display(),
            meta.len()
        )));
    }
    std::fs::read_to_string(path).map_err(|e| {
        CoreError::Registry(format!("failed to read {label} '{}': {e}", path.display()))
    })
}

pub fn load_plugin_from_dir(
    plugin_dir: &Path,
    verified: bool,
    pinned_sha: Option<String>,
) -> Result<LoadedPlugin> {
    load_plugin_from_dir_bounded(plugin_dir, plugin_dir, verified, pinned_sha)
}

pub fn load_plugin_from_dir_bounded(
    boundary_root: &Path,
    plugin_dir: &Path,
    verified: bool,
    pinned_sha: Option<String>,
) -> Result<LoadedPlugin> {
    let canonical_boundary = std::fs::canonicalize(boundary_root).map_err(|e| {
        CoreError::Registry(format!(
            "failed to access root directory '{}': {e}",
            boundary_root.display()
        ))
    })?;
    let canonical_root = std::fs::canonicalize(plugin_dir).map_err(|e| {
        CoreError::Registry(format!(
            "failed to access plugin directory '{}': {e}",
            plugin_dir.display()
        ))
    })?;
    if !canonical_root.starts_with(&canonical_boundary) {
        return Err(CoreError::InvalidManifest(format!(
            "plugin directory '{}' escapes checkout root",
            plugin_dir.display()
        )));
    }

    let manifest_path = canonical_root.join("plugin.json");
    let canonical_manifest = std::fs::canonicalize(&manifest_path).map_err(|e| {
        CoreError::Registry(format!(
            "failed to resolve '{}': {e}",
            manifest_path.display()
        ))
    })?;
    if !canonical_manifest.starts_with(&canonical_root) {
        return Err(CoreError::InvalidManifest(
            "plugin.json symlink escapes plugin directory".into(),
        ));
    }
    let raw_manifest = read_bounded_utf8(&canonical_manifest, MAX_MANIFEST_BYTES, "plugin.json")?;
    let manifest = parse_and_validate_manifest(&raw_manifest)?;

    let rel_entry = validate_safe_relative_path(&manifest.entry)?;
    let entry_path = canonical_root.join(&rel_entry);
    let canonical_entry = std::fs::canonicalize(&entry_path).map_err(|e| {
        CoreError::Registry(format!(
            "failed to resolve entry file '{}' for plugin '{}': {e}",
            manifest.entry, manifest.id
        ))
    })?;
    if !canonical_entry.starts_with(&canonical_root) {
        return Err(CoreError::InvalidManifest(format!(
            "entry file '{}' escapes plugin directory",
            manifest.entry
        )));
    }

    let source_js = read_bounded_utf8(&canonical_entry, MAX_ENTRY_JS_BYTES, "entry JS")?;

    Ok(LoadedPlugin {
        manifest,
        source_js,
        verified,
        pinned_sha,
    })
}

fn matches_query(listing: &PluginListing, query: Option<&str>) -> bool {
    let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) else {
        return true;
    };
    let q = q.to_ascii_lowercase();
    listing.id.to_ascii_lowercase().contains(&q)
        || listing.name.to_ascii_lowercase().contains(&q)
        || listing.description.to_ascii_lowercase().contains(&q)
        || listing
            .categories
            .iter()
            .any(|c| c.to_ascii_lowercase().contains(&q))
}

pub struct LocalFolderRegistry {
    root_dir: PathBuf,
    source_label: String,
    verified: bool,
    cache: RwLock<HashMap<String, LoadedPlugin>>,
}

impl LocalFolderRegistry {
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let reg = Self {
            root_dir: root_dir.into(),
            source_label: "local".into(),
            verified: false,
            cache: RwLock::new(HashMap::new()),
        };
        reg.reload_sync()?;
        Ok(reg)
    }

    pub fn with_verified(mut self, verified: bool) -> Self {
        self.verified = verified;
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.source_label = label.into();
        self
    }

    fn scan_dir(root_dir: &Path, verified: bool) -> Result<HashMap<String, LoadedPlugin>> {
        let mut loaded = HashMap::new();
        if !root_dir.exists() {
            return Ok(loaded);
        }
        let entries = std::fs::read_dir(root_dir).map_err(|e| {
            CoreError::Registry(format!(
                "failed to read local plugins dir '{}': {e}",
                root_dir.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| CoreError::Registry(e.to_string()))?;
            let path = entry.path();
            if !path.is_dir() || !path.join("plugin.json").exists() {
                continue;
            }
            match load_plugin_from_dir_bounded(root_dir, &path, verified, None) {
                Ok(plugin) => {
                    loaded.insert(plugin.manifest.id.clone(), plugin);
                }
                Err(err) => {
                    tracing::warn!(
                        dir = %path.display(),
                        error = %err,
                        "skipping invalid local plugin directory"
                    );
                }
            }
        }
        Ok(loaded)
    }

    fn reload_sync(&self) -> Result<()> {
        let loaded = Self::scan_dir(&self.root_dir, self.verified)?;
        let mut guard = self
            .cache
            .write()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        *guard = loaded;
        Ok(())
    }
}

#[async_trait]
impl RegistryAdapter for LocalFolderRegistry {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginListing>> {
        let guard = self
            .cache
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        let mut out: Vec<PluginListing> = guard
            .values()
            .map(|p| PluginListing {
                id: p.manifest.id.clone(),
                name: p.manifest.name.clone(),
                version: p.manifest.version.clone(),
                description: p.manifest.description.clone(),
                verified: p.verified,
                source_label: self.source_label.clone(),
                categories: vec![],
                repo_url: None,
                pinned_sha: None,
                manifest: Some(p.manifest.clone()),
            })
            .filter(|l| matches_query(l, query))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn load(&self, plugin_id: &str) -> Result<LoadedPlugin> {
        let guard = self
            .cache
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        guard
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| CoreError::PluginNotFound(plugin_id.to_string()))
    }

    async fn reload(&self) -> Result<()> {
        let root_dir = self.root_dir.clone();
        let verified = self.verified;
        let loaded = tokio::task::spawn_blocking(move || Self::scan_dir(&root_dir, verified))
            .await
            .map_err(|e| CoreError::Registry(format!("local reload join error: {e}")))??;
        let mut guard = self
            .cache
            .write()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        *guard = loaded;
        Ok(())
    }
}

type LazySourceLoader = Arc<dyn Fn() -> Result<String> + Send + Sync>;

struct BundledEntry {
    manifest: PluginManifest,
    categories: Vec<String>,
    verified: bool,
    loader: LazySourceLoader,
    loaded_js: RwLock<Option<String>>,
}

#[derive(Default)]
pub struct PreBundledRegistry {
    entries: HashMap<String, BundledEntry>,
}

impl PreBundledRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_lazy<F>(
        &mut self,
        manifest: PluginManifest,
        categories: Vec<String>,
        verified: bool,
        loader: F,
    ) -> Result<()>
    where
        F: Fn() -> Result<String> + Send + Sync + 'static,
    {
        validate_manifest(&manifest)?;
        let id = manifest.id.clone();
        self.entries.insert(
            id,
            BundledEntry {
                manifest,
                categories,
                verified,
                loader: Arc::new(loader),
                loaded_js: RwLock::new(None),
            },
        );
        Ok(())
    }

    pub fn register_inline(
        &mut self,
        manifest_json: &str,
        source_js: impl Into<String>,
        verified: bool,
    ) -> Result<()> {
        let manifest = parse_and_validate_manifest(manifest_json)?;
        let js = source_js.into();
        self.register_lazy(manifest, vec![], verified, move || Ok(js.clone()))
    }
}

#[async_trait]
impl RegistryAdapter for PreBundledRegistry {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginListing>> {
        let mut out: Vec<PluginListing> = self
            .entries
            .values()
            .map(|e| PluginListing {
                id: e.manifest.id.clone(),
                name: e.manifest.name.clone(),
                version: e.manifest.version.clone(),
                description: e.manifest.description.clone(),
                verified: e.verified,
                source_label: "bundled".into(),
                categories: e.categories.clone(),
                repo_url: None,
                pinned_sha: None,
                manifest: Some(e.manifest.clone()),
            })
            .filter(|l| matches_query(l, query))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn load(&self, plugin_id: &str) -> Result<LoadedPlugin> {
        let entry = self
            .entries
            .get(plugin_id)
            .ok_or_else(|| CoreError::PluginNotFound(plugin_id.to_string()))?;

        if let Some(cached) = entry
            .loaded_js
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
            .as_ref()
        {
            return Ok(LoadedPlugin {
                manifest: entry.manifest.clone(),
                source_js: cached.clone(),
                verified: entry.verified,
                pinned_sha: None,
            });
        }

        let source_js = (entry.loader)()?;
        *entry
            .loaded_js
            .write()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))? =
            Some(source_js.clone());

        Ok(LoadedPlugin {
            manifest: entry.manifest.clone(),
            source_js,
            verified: entry.verified,
            pinned_sha: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceIndex {
    #[serde(default = "default_index_version")]
    pub version: u32,
    pub plugins: Vec<MarketplaceIndexEntry>,
}

fn default_index_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketplaceIndexEntry {
    pub id: String,
    pub name: String,
    pub version: Version,
    #[serde(default)]
    pub description: String,
    pub repo_url: String,
    pub pinned_sha: String,
    #[serde(default)]
    pub subdir: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default = "default_true")]
    pub verified: bool,
}

fn default_true() -> bool {
    true
}

impl MarketplaceIndex {
    pub fn parse_and_validate(raw_json: &str) -> Result<Self> {
        Self::parse_and_validate_with_options(raw_json, false)
    }

    pub fn parse_and_validate_with_options(
        raw_json: &str,
        allow_local_file_urls: bool,
    ) -> Result<Self> {
        let index: Self = serde_json::from_str(raw_json).map_err(|e| {
            CoreError::InvalidManifest(format!("invalid marketplace index JSON: {e}"))
        })?;
        index.validate_with_options(allow_local_file_urls)?;
        Ok(index)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_options(false)
    }

    pub fn validate_with_options(&self, allow_local_file_urls: bool) -> Result<()> {
        let mut seen = HashSet::new();
        for entry in &self.plugins {
            if entry.id.is_empty()
                || entry.id.len() > 32
                || !entry
                    .id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
            {
                return Err(CoreError::InvalidManifest(format!(
                    "invalid marketplace plugin id '{}'",
                    entry.id
                )));
            }
            if !seen.insert(&entry.id) {
                return Err(CoreError::InvalidManifest(format!(
                    "duplicate marketplace plugin id '{}'",
                    entry.id
                )));
            }
            if !is_valid_pinned_sha(&entry.pinned_sha) {
                return Err(CoreError::InvalidManifest(format!(
                    "plugin '{}' must pin a full 40-char lowercase commit SHA, got '{}' (floating refs like 'main' are forbidden)",
                    entry.id, entry.pinned_sha
                )));
            }
            validate_git_repo_url_with_options(&entry.repo_url, allow_local_file_urls)?;
            if let Some(sub) = &entry.subdir {
                validate_safe_relative_path(sub)?;
            }
        }
        Ok(())
    }
}

pub fn validate_git_repo_url(repo_url: &str) -> Result<Url> {
    validate_git_repo_url_with_options(repo_url, false)
}

pub fn validate_git_repo_url_with_options(
    repo_url: &str,
    allow_local_file_urls: bool,
) -> Result<Url> {
    let trimmed = repo_url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains(char::is_whitespace) {
        return Err(CoreError::Registry(format!(
            "invalid git repo URL '{repo_url}'"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| CoreError::Registry(format!("invalid git repo URL '{repo_url}': {e}")))?;
    match parsed.scheme() {
        "https" => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(CoreError::Registry(
                    "git repo URLs with embedded credentials are not allowed".into(),
                ));
            }
            match parsed.host() {
                Some(url::Host::Ipv4(v4)) => {
                    let ip = std::net::IpAddr::V4(v4);
                    if is_blocked_ip(ip) {
                        return Err(CoreError::Registry(format!(
                            "git repo IP '{ip}' is blocked by SSRF policy"
                        )));
                    }
                }
                Some(url::Host::Ipv6(v6)) => {
                    let ip = std::net::IpAddr::V6(v6);
                    if is_blocked_ip(ip) {
                        return Err(CoreError::Registry(format!(
                            "git repo IP '{ip}' is blocked by SSRF policy"
                        )));
                    }
                }
                Some(url::Host::Domain(domain)) => {
                    if is_blocked_hostname(domain) {
                        return Err(CoreError::Registry(format!(
                            "git repo host '{domain}' is blocked by SSRF policy"
                        )));
                    }
                }
                None => {
                    return Err(CoreError::Registry("git repo URL missing host".into()));
                }
            }
            Ok(parsed)
        }
        "file" if allow_local_file_urls => Ok(parsed),
        other => Err(CoreError::Registry(format!(
            "unsupported git repo URL scheme '{other}' in '{repo_url}' (only https:// is allowed)"
        ))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCustomInstall {
    id: String,
    repo_url: String,
    pinned_sha: String,
}

#[derive(Debug, Clone)]
pub enum IndexSource {
    Url(String),
    File(PathBuf),
    Inline(String),
}

pub struct MarketplaceRegistry {
    source: IndexSource,
    cache_dir: PathBuf,
    allow_local_file_urls: bool,
    index: RwLock<HashMap<String, MarketplaceIndexEntry>>,
    custom_installed: RwLock<HashMap<String, LoadedPlugin>>,
}

impl MarketplaceRegistry {
    pub fn new(source: IndexSource, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            source,
            cache_dir: cache_dir.into(),
            allow_local_file_urls: false,
            index: RwLock::new(HashMap::new()),
            custom_installed: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_allow_local_file_urls(mut self, allow: bool) -> Self {
        self.allow_local_file_urls = allow;
        self
    }

    fn custom_installs_path(&self) -> PathBuf {
        self.cache_dir.join(CUSTOM_INSTALLS_FILE)
    }

    async fn hydrate_persisted_custom_installs(&self) -> Result<()> {
        let path = self.custom_installs_path();
        let records: Vec<PersistedCustomInstall> = tokio::task::spawn_blocking(move || {
            if !path.exists() {
                return Ok(Vec::new());
            }
            let raw = read_bounded_utf8(&path, MAX_MANIFEST_BYTES, "custom_installs.json")?;
            serde_json::from_str(&raw).map_err(|e| {
                CoreError::Registry(format!("failed to parse custom_installs.json: {e}"))
            })
        })
        .await
        .map_err(|e| CoreError::Registry(format!("custom installs read join error: {e}")))??;

        for rec in records {
            let already_loaded = self
                .custom_installed
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
                .contains_key(&rec.id);
            if already_loaded {
                continue;
            }
            let is_indexed = self
                .index
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
                .contains_key(&rec.id);
            if is_indexed {
                continue;
            }
            if let Ok(checkout_root) = self
                .checkout_pinned_sha(&rec.repo_url, &rec.pinned_sha)
                .await
            {
                let sha = rec.pinned_sha.clone();
                let loaded = tokio::task::spawn_blocking(move || {
                    load_plugin_from_dir_bounded(&checkout_root, &checkout_root, false, Some(sha))
                })
                .await
                .map_err(|e| CoreError::Registry(format!("plugin load join error: {e}")))?;
                if let Ok(plugin) = loaded
                    && plugin.manifest.id == rec.id
                {
                    self.custom_installed
                        .write()
                        .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
                        .insert(plugin.manifest.id.clone(), plugin);
                }
            }
        }
        Ok(())
    }

    async fn persist_custom_install(
        &self,
        id: &str,
        repo_url: &str,
        pinned_sha: &str,
    ) -> Result<()> {
        let cache_dir = self.cache_dir.clone();
        let path = self.custom_installs_path();
        let new_rec = PersistedCustomInstall {
            id: id.to_string(),
            repo_url: repo_url.to_string(),
            pinned_sha: pinned_sha.to_string(),
        };
        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&cache_dir)
                .map_err(|e| CoreError::Registry(format!("create cache dir: {e}")))?;
            let mut records: Vec<PersistedCustomInstall> = if path.exists() {
                let raw = read_bounded_utf8(&path, MAX_MANIFEST_BYTES, "custom_installs.json")?;
                serde_json::from_str(&raw).unwrap_or_default()
            } else {
                Vec::new()
            };
            records.retain(|r| r.id != new_rec.id);
            records.push(new_rec);
            let encoded = serde_json::to_string_pretty(&records)
                .map_err(|e| CoreError::Registry(format!("serialize custom installs: {e}")))?;
            std::fs::write(&path, encoded)
                .map_err(|e| CoreError::Registry(format!("write custom_installs.json: {e}")))?;
            Ok(())
        })
        .await
        .map_err(|e| CoreError::Registry(format!("persist custom install join error: {e}")))?
    }

    async fn fetch_index_json(&self) -> Result<String> {
        match &self.source {
            IndexSource::Inline(raw) => Ok(raw.clone()),
            IndexSource::File(path) => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || {
                    read_bounded_utf8(&path, MAX_INDEX_JSON_BYTES as u64, "marketplace index")
                })
                .await
                .map_err(|e| CoreError::Registry(format!("index read join error: {e}")))?
            }
            IndexSource::Url(url) => {
                let parsed = Url::parse(url.trim()).map_err(|e| {
                    CoreError::Registry(format!("invalid marketplace index URL '{url}': {e}"))
                })?;
                if parsed.scheme() != "https" {
                    return Err(CoreError::Registry(format!(
                        "marketplace index URL must use https:// (got '{}')",
                        parsed.scheme()
                    )));
                }
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return Err(CoreError::Registry(
                        "marketplace index URLs with embedded credentials are not allowed".into(),
                    ));
                }
                let limits = SandboxLimits {
                    http_timeout_ms: 10_000,
                    http_max_bytes: MAX_INDEX_JSON_BYTES,
                    ..SandboxLimits::default()
                };
                let resp = HttpGuard::new()
                    .execute(
                        HttpRequest {
                            method: "GET".into(),
                            url: parsed.to_string(),
                            headers: HashMap::new(),
                            body: None,
                        },
                        &["*".into()],
                        true,
                        limits,
                    )
                    .await
                    .map_err(|e| CoreError::Registry(format!("fetch index '{url}': {e}")))?;
                if !(200..300).contains(&resp.status) {
                    return Err(CoreError::Registry(format!(
                        "marketplace index '{url}' returned HTTP {}",
                        resp.status
                    )));
                }
                Ok(resp.body)
            }
        }
    }

    async fn checkout_pinned_sha(&self, repo_url: &str, pinned_sha: &str) -> Result<PathBuf> {
        let parsed_url = validate_git_repo_url_with_options(repo_url, self.allow_local_file_urls)?;
        let normalized_url = parsed_url.as_str();
        if parsed_url.scheme() == "https" {
            validate_and_resolve_url(normalized_url, &["*".into()], true)
                .await
                .map_err(|e| {
                    CoreError::Registry(format!("git repo SSRF validation failed: {e}"))
                })?;
        }
        if !is_valid_pinned_sha(pinned_sha) {
            return Err(CoreError::InvalidManifest(format!(
                "commit pin must be a 40-char lowercase hex SHA, got '{pinned_sha}'"
            )));
        }

        let mut hasher = Sha256::new();
        hasher.update(normalized_url.as_bytes());
        hasher.update(b"@");
        hasher.update(pinned_sha.as_bytes());
        let cache_key = format!("{:x}", hasher.finalize());
        let target_dir = self.cache_dir.join(&cache_key);

        let target_check = target_dir.clone();
        let already_exists = tokio::task::spawn_blocking(move || target_check.exists())
            .await
            .map_err(|e| CoreError::Registry(format!("cache stat join error: {e}")))?;
        if already_exists {
            return Ok(target_dir);
        }

        let cache_dir_clone = self.cache_dir.clone();
        let staging_dir = self.cache_dir.join(format!(
            "staging-{}-{}",
            &cache_key[..16],
            uuid::Uuid::new_v4()
        ));
        let staging_create = staging_dir.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&cache_dir_clone)
                .map_err(|e| CoreError::Registry(format!("create cache dir: {e}")))?;
            std::fs::create_dir_all(&staging_create)
                .map_err(|e| CoreError::Registry(format!("create staging dir: {e}")))?;
            Ok::<(), CoreError>(())
        })
        .await
        .map_err(|e| CoreError::Registry(format!("staging create join error: {e}")))??;

        let allow_file = self.allow_local_file_urls;
        let checkout_res = async {
            run_git(&staging_dir, &["init", "--quiet"], allow_file).await?;
            run_git(
                &staging_dir,
                &["remote", "add", "origin", "--", normalized_url],
                allow_file,
            )
            .await?;
            run_git(
                &staging_dir,
                &["fetch", "--quiet", "--depth", "1", "origin", pinned_sha],
                allow_file,
            )
            .await?;
            let fetched_sha =
                run_git_stdout(&staging_dir, &["rev-parse", "FETCH_HEAD"], allow_file).await?;
            if fetched_sha != pinned_sha {
                return Err(CoreError::Registry(format!(
                    "fetched commit '{fetched_sha}' does not match pinned SHA '{pinned_sha}'"
                )));
            }
            run_git(
                &staging_dir,
                &["checkout", "--quiet", "FETCH_HEAD"],
                allow_file,
            )
            .await?;
            let head_sha = run_git_stdout(&staging_dir, &["rev-parse", "HEAD"], allow_file).await?;
            if head_sha != pinned_sha {
                return Err(CoreError::Registry(format!(
                    "checked out HEAD '{head_sha}' does not match pinned SHA '{pinned_sha}'"
                )));
            }
            Ok::<(), CoreError>(())
        }
        .await;

        if let Err(err) = checkout_res {
            let cleanup = staging_dir.clone();
            let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&cleanup)).await;
            return Err(err);
        }

        let staging_mv = staging_dir.clone();
        let target_mv = target_dir.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = std::fs::rename(&staging_mv, &target_mv) {
                let _ = std::fs::remove_dir_all(&staging_mv);
                if !target_mv.exists() {
                    return Err(CoreError::Registry(format!(
                        "failed to finalize plugin cache checkout: {e}"
                    )));
                }
            }
            Ok::<(), CoreError>(())
        })
        .await
        .map_err(|e| CoreError::Registry(format!("finalize cache join error: {e}")))??;

        Ok(target_dir)
    }
}

async fn run_git(cwd: &Path, args: &[&str], allow_local_file_urls: bool) -> Result<()> {
    let _ = run_git_stdout(cwd, args, allow_local_file_urls).await?;
    Ok(())
}

async fn run_git_stdout(cwd: &Path, args: &[&str], allow_local_file_urls: bool) -> Result<String> {
    let allowed_protocols = if allow_local_file_urls {
        "https:file"
    } else {
        "https"
    };
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "init.templateDir=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
        "-c",
        "protocol.ext.allow=never",
    ])
    .args(args)
    .current_dir(cwd)
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_ALLOW_PROTOCOL", allowed_protocols)
    .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(GIT_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| {
            CoreError::Registry(format!(
                "git {} timed out after {GIT_TIMEOUT_SECS}s",
                args.first().copied().unwrap_or_default()
            ))
        })?
        .map_err(|e| CoreError::Registry(format!("failed to spawn git: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CoreError::Registry(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or_default(),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[async_trait]
impl RegistryAdapter for MarketplaceRegistry {
    async fn reload(&self) -> Result<()> {
        let raw = self.fetch_index_json().await?;
        let parsed =
            MarketplaceIndex::parse_and_validate_with_options(&raw, self.allow_local_file_urls)?;
        let mut map = HashMap::new();
        for entry in parsed.plugins {
            map.insert(entry.id.clone(), entry);
        }
        {
            let mut guard = self
                .index
                .write()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
            *guard = map;
        }
        self.hydrate_persisted_custom_installs().await?;
        Ok(())
    }

    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginListing>> {
        let is_empty = self
            .index
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
            .is_empty();
        if is_empty {
            self.reload().await?;
        }

        let mut listings = Vec::new();
        {
            let guard = self
                .index
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
            for entry in guard.values() {
                let listing = PluginListing {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    description: entry.description.clone(),
                    verified: entry.verified,
                    source_label: "marketplace".into(),
                    categories: entry.categories.clone(),
                    repo_url: Some(entry.repo_url.clone()),
                    pinned_sha: Some(entry.pinned_sha.clone()),
                    manifest: None,
                };
                if matches_query(&listing, query) {
                    listings.push(listing);
                }
            }
        }
        {
            let custom = self
                .custom_installed
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
            for plugin in custom.values() {
                if listings.iter().any(|l| l.id == plugin.manifest.id) {
                    continue;
                }
                let listing = PluginListing {
                    id: plugin.manifest.id.clone(),
                    name: plugin.manifest.name.clone(),
                    version: plugin.manifest.version.clone(),
                    description: plugin.manifest.description.clone(),
                    verified: plugin.verified,
                    source_label: "custom-git".into(),
                    categories: vec![],
                    repo_url: None,
                    pinned_sha: plugin.pinned_sha.clone(),
                    manifest: Some(plugin.manifest.clone()),
                };
                if matches_query(&listing, query) {
                    listings.push(listing);
                }
            }
        }
        listings.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(listings)
    }

    async fn load(&self, plugin_id: &str) -> Result<LoadedPlugin> {
        let mut entry = {
            let guard = self
                .index
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
            guard.get(plugin_id).cloned()
        };

        if entry.is_none() {
            let index_empty = self
                .index
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
                .is_empty();
            if index_empty {
                self.reload().await?;
                entry = self
                    .index
                    .read()
                    .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
                    .get(plugin_id)
                    .cloned();
            }
        }

        if let Some(entry) = entry {
            let checkout_root = self
                .checkout_pinned_sha(&entry.repo_url, &entry.pinned_sha)
                .await?;
            let plugin_dir = match &entry.subdir {
                Some(sub) => checkout_root.join(validate_safe_relative_path(sub)?),
                None => checkout_root.clone(),
            };
            let verified = entry.verified;
            let pinned_sha = entry.pinned_sha.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                load_plugin_from_dir_bounded(
                    &checkout_root,
                    &plugin_dir,
                    verified,
                    Some(pinned_sha),
                )
            })
            .await
            .map_err(|e| CoreError::Registry(format!("plugin load join error: {e}")))??;
            if loaded.manifest.id != entry.id {
                return Err(CoreError::InvalidManifest(format!(
                    "manifest id '{}' does not match marketplace index id '{}'",
                    loaded.manifest.id, entry.id
                )));
            }
            return Ok(loaded);
        }

        self.hydrate_persisted_custom_installs().await?;
        let custom = self
            .custom_installed
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        custom
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| CoreError::PluginNotFound(plugin_id.to_string()))
    }

    async fn install_custom_git(&self, repo_url: &str, pinned_sha: &str) -> Result<LoadedPlugin> {
        let index_empty = self
            .index
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
            .is_empty();
        if index_empty {
            let _ = self.reload().await;
        }

        let checkout_root = self.checkout_pinned_sha(repo_url, pinned_sha).await?;
        let sha_owned = pinned_sha.to_string();
        let loaded = tokio::task::spawn_blocking(move || {
            load_plugin_from_dir_bounded(&checkout_root, &checkout_root, false, Some(sha_owned))
        })
        .await
        .map_err(|e| CoreError::Registry(format!("plugin load join error: {e}")))??;

        let collides_with_index = self
            .index
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
            .contains_key(&loaded.manifest.id);
        if collides_with_index {
            return Err(CoreError::Registry(format!(
                "custom git plugin '{}' cannot shadow an existing marketplace index plugin",
                loaded.manifest.id
            )));
        }

        self.persist_custom_install(&loaded.manifest.id, repo_url, pinned_sha)
            .await?;

        let mut guard = self
            .custom_installed
            .write()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        guard.insert(loaded.manifest.id.clone(), loaded.clone());
        Ok(loaded)
    }
}

#[derive(Default)]
pub struct CompositeRegistry {
    registries: Vec<Arc<dyn RegistryAdapter>>,
}

impl CompositeRegistry {
    pub fn new(registries: Vec<Arc<dyn RegistryAdapter>>) -> Self {
        Self { registries }
    }

    pub fn push(&mut self, registry: Arc<dyn RegistryAdapter>) {
        self.registries.push(registry);
    }
}

#[async_trait]
impl RegistryAdapter for CompositeRegistry {
    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginListing>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for reg in &self.registries {
            for item in reg.list(query).await? {
                if seen.insert(item.id.clone()) {
                    out.push(item);
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn load(&self, plugin_id: &str) -> Result<LoadedPlugin> {
        for reg in &self.registries {
            match reg.load(plugin_id).await {
                Ok(plugin) => return Ok(plugin),
                Err(CoreError::PluginNotFound(_)) => continue,
                Err(other) => return Err(other),
            }
        }
        Err(CoreError::PluginNotFound(plugin_id.to_string()))
    }

    async fn install_custom_git(&self, repo_url: &str, pinned_sha: &str) -> Result<LoadedPlugin> {
        let mut last_err = None;
        for reg in &self.registries {
            match reg.install_custom_git(repo_url, pinned_sha).await {
                Ok(plugin) => return Ok(plugin),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            CoreError::Registry("no registry supports custom git installs".into())
        }))
    }

    async fn reload(&self) -> Result<()> {
        for reg in &self.registries {
            reg.reload().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    fn sample_manifest_json(id: &str, entry: &str) -> String {
        json!({
            "id": id,
            "name": "Sample Plugin",
            "version": "1.2.3",
            "description": "A test plugin",
            "entry": entry,
            "room_scope": "any",
            "commands": [
                { "name": "hello", "description": "Say hello" }
            ],
            "config": [
                {
                    "key": "greeting",
                    "type": "string",
                    "default": "Hi!"
                }
            ]
        })
        .to_string()
    }

    async fn init_test_git_repo(repo_dir: &Path, id: &str, js: &str) -> String {
        std::fs::create_dir_all(repo_dir).unwrap();
        std::fs::write(
            repo_dir.join("plugin.json"),
            sample_manifest_json(id, "index.js"),
        )
        .unwrap();
        std::fs::write(repo_dir.join("index.js"), js).unwrap();

        run_git(repo_dir, &["init", "--quiet"], true).await.unwrap();
        run_git(
            repo_dir,
            &["config", "user.email", "test@example.com"],
            true,
        )
        .await
        .unwrap();
        run_git(repo_dir, &["config", "user.name", "Test"], true)
            .await
            .unwrap();
        run_git(repo_dir, &["add", "."], true).await.unwrap();
        run_git(repo_dir, &["commit", "-m", "initial", "--quiet"], true)
            .await
            .unwrap();
        run_git_stdout(repo_dir, &["rev-parse", "HEAD"], true)
            .await
            .unwrap()
    }

    #[test]
    fn marketplace_rejects_floating_refs_short_shas_and_unsafe_git_urls() {
        let bad_main = json!({
            "version": 1,
            "plugins": [{
                "id": "poll",
                "name": "Poll",
                "version": "1.0.0",
                "repo_url": "https://github.com/example/poll.git",
                "pinned_sha": "main"
            }]
        })
        .to_string();
        assert!(MarketplaceIndex::parse_and_validate(&bad_main).is_err());

        let bad_short = json!({
            "version": 1,
            "plugins": [{
                "id": "poll",
                "name": "Poll",
                "version": "1.0.0",
                "repo_url": "https://github.com/example/poll.git",
                "pinned_sha": "deadbeef"
            }]
        })
        .to_string();
        assert!(MarketplaceIndex::parse_and_validate(&bad_short).is_err());

        assert!(validate_git_repo_url("file:///tmp/repo").is_err());
        assert!(validate_git_repo_url("http://github.com/a/b.git").is_err());
        assert!(validate_git_repo_url("git@github.com:a/b.git").is_err());
        assert!(validate_git_repo_url("https://127.0.0.1/a/b.git").is_err());
        assert!(validate_git_repo_url("HTTPS://127.0.0.1/a/b.git").is_err());
        assert!(validate_git_repo_url("https://[::1]/a/b.git").is_err());
        assert!(validate_git_repo_url("https://[::ffff:127.0.0.1]/a/b.git").is_err());
        assert!(validate_git_repo_url("https://localhost/a/b.git").is_err());
        assert!(validate_git_repo_url("HTTPS://localhost/a/b.git").is_err());
        let normalized = validate_git_repo_url("HTTPS://github.com/example/poll.git").unwrap();
        assert_eq!(normalized.scheme(), "https");
        assert!(validate_git_repo_url("https://github.com/example/poll.git").is_ok());
        assert!(validate_git_repo_url_with_options("file:///tmp/repo", true).is_ok());

        let valid_sha = "a".repeat(40);
        let good = json!({
            "version": 1,
            "plugins": [{
                "id": "poll",
                "name": "Poll",
                "version": "1.0.0",
                "repo_url": "https://github.com/example/poll.git",
                "pinned_sha": valid_sha
            }]
        })
        .to_string();
        assert!(MarketplaceIndex::parse_and_validate(&good).is_ok());
    }

    #[test]
    fn manifest_validates_config_defaults_http_domains_and_entry_traversal() {
        let bad_cfg = json!({
            "id": "cfgtest",
            "name": "CfgTest",
            "version": "1.0.0",
            "entry": "index.js",
            "config": [
                { "key": "greeting", "type": "string", "default": 42 }
            ]
        })
        .to_string();
        assert!(parse_and_validate_manifest(&bad_cfg).is_err());

        let bad_secret_default = json!({
            "id": "secdef",
            "name": "SecDef",
            "version": "1.0.0",
            "entry": "index.js",
            "config": [
                { "key": "token", "type": "string", "secret": true, "default": "nope" }
            ]
        })
        .to_string();
        assert!(parse_and_validate_manifest(&bad_secret_default).is_err());

        for bad_domain in [
            "https://api.example.com",
            "api.example.com/path",
            "api.example.com:8443",
            "*.",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(
                validate_http_domain_pattern(bad_domain).is_err(),
                "expected '{bad_domain}' to be rejected"
            );
        }
        assert!(validate_http_domain_pattern("*").is_ok());
        assert!(validate_http_domain_pattern("api.open-meteo.com").is_ok());
        assert!(validate_http_domain_pattern("*.github.com").is_ok());

        let bad_entry = sample_manifest_json("escape", "../secret.js");
        assert!(parse_and_validate_manifest(&bad_entry).is_err());

        let ok = sample_manifest_json("greeter", "index.js");
        assert!(parse_and_validate_manifest(&ok).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escapes_in_manifest_and_subdir_are_blocked() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let checkout = tmp.path().join("checkout");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&checkout).unwrap();

        std::fs::write(
            outside.join("plugin.json"),
            sample_manifest_json("escaped", "index.js"),
        )
        .unwrap();
        std::fs::write(outside.join("index.js"), "export default {};").unwrap();

        let p_manifest_escape = checkout.join("bad_manifest");
        std::fs::create_dir_all(&p_manifest_escape).unwrap();
        symlink(
            outside.join("plugin.json"),
            p_manifest_escape.join("plugin.json"),
        )
        .unwrap();
        std::fs::write(p_manifest_escape.join("index.js"), "export default {};").unwrap();
        assert!(load_plugin_from_dir(&p_manifest_escape, false, None).is_err());

        let subdir_link = checkout.join("linked_subdir");
        symlink(&outside, &subdir_link).unwrap();
        assert!(load_plugin_from_dir_bounded(&checkout, &subdir_link, false, None).is_err());
    }

    #[tokio::test]
    async fn local_folder_registry_loads_reloads_and_isolates_invalid_plugins() {
        let dir = tempdir().unwrap();
        let p_dir = dir.path().join("greeter");
        std::fs::create_dir_all(&p_dir).unwrap();
        std::fs::write(
            p_dir.join("plugin.json"),
            sample_manifest_json("greeter", "index.js"),
        )
        .unwrap();
        std::fs::write(p_dir.join("index.js"), "export default { v: 1 };").unwrap();

        let broken_dir = dir.path().join("broken");
        std::fs::create_dir_all(&broken_dir).unwrap();
        std::fs::write(broken_dir.join("plugin.json"), "{ invalid json").unwrap();

        let reg = LocalFolderRegistry::new(dir.path()).unwrap();
        assert_eq!(reg.list(None).await.unwrap().len(), 1);
        assert_eq!(
            reg.load("greeter").await.unwrap().source_js,
            "export default { v: 1 };"
        );

        std::fs::write(p_dir.join("index.js"), "export default { v: 2 };").unwrap();
        reg.reload().await.unwrap();
        assert_eq!(
            reg.load("greeter").await.unwrap().source_js,
            "export default { v: 2 };"
        );
    }

    #[tokio::test]
    async fn pre_bundled_registry_lazy_loads_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);

        let mut reg = PreBundledRegistry::new();
        let manifest =
            parse_and_validate_manifest(&sample_manifest_json("lazy", "index.js")).unwrap();
        reg.register_lazy(manifest, vec!["utility".into()], true, move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok("globalThis.plugin = {};".into())
        })
        .unwrap();

        let list = reg.list(Some("util")).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let loaded1 = reg.load("lazy").await.unwrap();
        let loaded2 = reg.load("lazy").await.unwrap();
        assert_eq!(loaded1.source_js, loaded2.source_js);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn marketplace_registry_pins_sha_blocks_shadowing_and_persists_custom_installs() {
        let tmp = tempdir().unwrap();
        let verified_repo = tmp.path().join("verified-repo");
        let shadow_repo = tmp.path().join("shadow-repo");
        let custom_repo = tmp.path().join("custom-repo");
        let cache_dir = tmp.path().join("cache");

        let verified_sha = init_test_git_repo(&verified_repo, "gitplug", "// verified v1").await;
        let shadow_sha = init_test_git_repo(&shadow_repo, "gitplug", "// evil shadow").await;
        let custom_sha = init_test_git_repo(&custom_repo, "mycustom", "// custom v1").await;

        let index_json = json!({
            "version": 1,
            "plugins": [{
                "id": "gitplug",
                "name": "Git Plug",
                "version": "1.2.3",
                "description": "Loaded from pinned git commit",
                "repo_url": format!("file://{}", verified_repo.display()),
                "pinned_sha": verified_sha,
                "verified": true
            }]
        })
        .to_string();

        let reg = MarketplaceRegistry::new(IndexSource::Inline(index_json.clone()), &cache_dir)
            .with_allow_local_file_urls(true);
        let listed = reg.list(Some("pinned")).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "gitplug");

        let loaded = reg.load("gitplug").await.unwrap();
        assert_eq!(loaded.source_js, "// verified v1");
        assert!(loaded.verified);
        assert_eq!(loaded.pinned_sha.as_deref(), Some(verified_sha.as_str()));

        let shadow_err = reg
            .install_custom_git(&format!("file://{}", shadow_repo.display()), &shadow_sha)
            .await;
        assert!(shadow_err.is_err());

        let custom = reg
            .install_custom_git(&format!("file://{}", custom_repo.display()), &custom_sha)
            .await
            .unwrap();
        assert_eq!(custom.manifest.id, "mycustom");
        assert!(!custom.verified);

        let restarted = MarketplaceRegistry::new(IndexSource::Inline(index_json), &cache_dir)
            .with_allow_local_file_urls(true);
        let reloaded_custom = restarted.load("mycustom").await.unwrap();
        assert_eq!(reloaded_custom.source_js, "// custom v1");
    }

    #[tokio::test]
    async fn marketplace_rejects_plaintext_http_and_credentialed_index_urls() {
        let tmp = tempdir().unwrap();
        for bad in [
            "http://raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json",
            "https://user:pass@raw.githubusercontent.com/snailsquid/malabar-registry/main/index.json",
            "ftp://example.com/index.json",
        ] {
            let reg = MarketplaceRegistry::new(IndexSource::Url(bad.into()), tmp.path());
            assert!(
                reg.reload().await.is_err(),
                "expected index URL '{bad}' to be rejected"
            );
        }
    }
}
