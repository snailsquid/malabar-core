use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::ports::RegistryAdapter;
use crate::types::{ConfigFieldType, LoadedPlugin, PluginListing, PluginManifest};
use crate::{CoreError, Result};

/// Validate that a Git commit reference is a strictly pinned 40-character lowercase hex SHA-1.
/// Floating refs like `main`, `master`, `HEAD`, tags, or short hashes are rejected.
pub fn is_valid_pinned_sha(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a relative path inside a plugin or repo directory (no `..`, no root/prefix).
pub fn validate_safe_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.trim().is_empty() {
        return Err(CoreError::InvalidManifest("path must not be empty".into()));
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

/// Parse and deeply validate a `plugin.json` manifest string.
pub fn parse_and_validate_manifest(raw_json: &str) -> Result<PluginManifest> {
    let manifest: PluginManifest = serde_json::from_str(raw_json)
        .map_err(|e| CoreError::InvalidManifest(format!("JSON parse error: {e}")))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Perform full validation of a `PluginManifest`, including config schema defaults and entry path.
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
        if domain.trim().is_empty() || domain.contains(char::is_whitespace) {
            return Err(CoreError::InvalidManifest(format!(
                "invalid http domain requirement '{domain}'"
            )));
        }
    }

    Ok(())
}

/// Load a plugin from a directory containing `plugin.json` and its entry JS file,
/// enforcing canonical path containment inside `plugin_dir`.
pub fn load_plugin_from_dir(
    plugin_dir: &Path,
    verified: bool,
    pinned_sha: Option<String>,
) -> Result<LoadedPlugin> {
    let canonical_root = std::fs::canonicalize(plugin_dir).map_err(|e| {
        CoreError::Registry(format!(
            "failed to access plugin directory '{}': {e}",
            plugin_dir.display()
        ))
    })?;
    let manifest_path = canonical_root.join("plugin.json");
    let raw_manifest = std::fs::read_to_string(&manifest_path).map_err(|e| {
        CoreError::Registry(format!("failed to read '{}': {e}", manifest_path.display()))
    })?;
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

    let source_js = std::fs::read_to_string(&canonical_entry).map_err(|e| {
        CoreError::Registry(format!(
            "failed to read entry JS '{}' for plugin '{}': {e}",
            canonical_entry.display(),
            manifest.id
        ))
    })?;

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

// ============================================================================
// 1. Local Folder Registry (with live reload)
// ============================================================================

/// Scans a local folder where each immediate subdirectory holds a `plugin.json` + entry JS.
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

    fn reload_sync(&self) -> Result<()> {
        let mut loaded = HashMap::new();
        if self.root_dir.exists() {
            let entries = std::fs::read_dir(&self.root_dir).map_err(|e| {
                CoreError::Registry(format!(
                    "failed to read local plugins dir '{}': {e}",
                    self.root_dir.display()
                ))
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| CoreError::Registry(e.to_string()))?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                if !path.join("plugin.json").exists() {
                    continue;
                }
                let plugin = load_plugin_from_dir(&path, self.verified, None)?;
                loaded.insert(plugin.manifest.id.clone(), plugin);
            }
        }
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
        self.reload_sync()
    }
}

// ============================================================================
// 2. Pre-Bundled / Lazy-Load Registry
// ============================================================================

type LazySourceLoader = Arc<dyn Fn() -> Result<String> + Send + Sync>;

struct BundledEntry {
    manifest: PluginManifest,
    categories: Vec<String>,
    verified: bool,
    loader: LazySourceLoader,
    loaded_js: RwLock<Option<String>>,
}

/// Pre-bundled plugins whose JS source is loaded lazily on first `load()` call.
#[derive(Default)]
pub struct PreBundledRegistry {
    entries: HashMap<String, BundledEntry>,
}

impl PreBundledRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a pre-bundled plugin with a lazy source loader.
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

    /// Convenience helper for registering an inline plugin (e.g. `include_str!` or tests).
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

// ============================================================================
// 3. GitHub Marketplace JSON Index & Custom Git Registry (strictly pinned SHAs)
// ============================================================================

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
    /// Parse and validate a Marketplace JSON index, rejecting any entry without a 40-hex pinned SHA.
    pub fn parse_and_validate(raw_json: &str) -> Result<Self> {
        let index: Self = serde_json::from_str(raw_json).map_err(|e| {
            CoreError::InvalidManifest(format!("invalid marketplace index JSON: {e}"))
        })?;
        index.validate()?;
        Ok(index)
    }

    pub fn validate(&self) -> Result<()> {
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
            validate_git_repo_url(&entry.repo_url)?;
            if let Some(sub) = &entry.subdir {
                validate_safe_relative_path(sub)?;
            }
        }
        Ok(())
    }
}

/// Validate a Git repository URL before passing it to `git`.
pub fn validate_git_repo_url(repo_url: &str) -> Result<()> {
    let trimmed = repo_url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains(char::is_whitespace) {
        return Err(CoreError::Registry(format!(
            "invalid git repo URL '{repo_url}'"
        )));
    }
    let allowed = trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("file://")
        || trimmed.starts_with("git@");
    if !allowed {
        return Err(CoreError::Registry(format!(
            "unsupported git repo URL scheme in '{repo_url}' (expected https://, git@, or file://)"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub enum IndexSource {
    Url(String),
    File(PathBuf),
    Inline(String),
}

/// Marketplace JSON Index + Custom Git registry backed by a local pinned-SHA checkout cache.
pub struct MarketplaceRegistry {
    source: IndexSource,
    cache_dir: PathBuf,
    index: RwLock<HashMap<String, MarketplaceIndexEntry>>,
    custom_installed: RwLock<HashMap<String, LoadedPlugin>>,
}

impl MarketplaceRegistry {
    pub fn new(source: IndexSource, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            source,
            cache_dir: cache_dir.into(),
            index: RwLock::new(HashMap::new()),
            custom_installed: RwLock::new(HashMap::new()),
        }
    }

    async fn fetch_index_json(&self) -> Result<String> {
        match &self.source {
            IndexSource::Inline(raw) => Ok(raw.clone()),
            IndexSource::File(path) => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || {
                    std::fs::read_to_string(&path).map_err(|e| {
                        CoreError::Registry(format!(
                            "failed to read marketplace index '{}': {e}",
                            path.display()
                        ))
                    })
                })
                .await
                .map_err(|e| CoreError::Registry(format!("index read join error: {e}")))?
            }
            IndexSource::Url(url) => {
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(10))
                    .build()
                    .map_err(|e| CoreError::Registry(format!("http client error: {e}")))?;
                let resp = client
                    .get(url)
                    .send()
                    .await
                    .map_err(|e| CoreError::Registry(format!("fetch index '{url}': {e}")))?;
                if !resp.status().is_success() {
                    return Err(CoreError::Registry(format!(
                        "marketplace index '{url}' returned HTTP {}",
                        resp.status()
                    )));
                }
                resp.text()
                    .await
                    .map_err(|e| CoreError::Registry(format!("read index body: {e}")))
            }
        }
    }

    async fn checkout_pinned_sha(&self, repo_url: &str, pinned_sha: &str) -> Result<PathBuf> {
        validate_git_repo_url(repo_url)?;
        if !is_valid_pinned_sha(pinned_sha) {
            return Err(CoreError::InvalidManifest(format!(
                "commit pin must be a 40-char lowercase hex SHA, got '{pinned_sha}'"
            )));
        }

        let mut hasher = Sha256::new();
        hasher.update(repo_url.as_bytes());
        hasher.update(b"@");
        hasher.update(pinned_sha.as_bytes());
        let cache_key = format!("{:x}", hasher.finalize());
        let target_dir = self.cache_dir.join(&cache_key[..24]);

        if target_dir.exists() {
            return Ok(target_dir);
        }

        std::fs::create_dir_all(&self.cache_dir)
            .map_err(|e| CoreError::Registry(format!("create cache dir: {e}")))?;

        let staging_dir = self.cache_dir.join(format!(
            "staging-{}-{}",
            &cache_key[..12],
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&staging_dir)
            .map_err(|e| CoreError::Registry(format!("create staging dir: {e}")))?;

        let checkout_res = async {
            run_git(&staging_dir, &["init", "--quiet"]).await?;
            run_git(&staging_dir, &["remote", "add", "origin", "--", repo_url]).await?;
            run_git(
                &staging_dir,
                &["fetch", "--quiet", "--depth", "1", "origin", pinned_sha],
            )
            .await?;
            run_git(&staging_dir, &["checkout", "--quiet", "FETCH_HEAD"]).await?;
            Ok::<(), CoreError>(())
        }
        .await;

        if let Err(err) = checkout_res {
            let _ = std::fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        // Rename atomically into cache; tolerate concurrent racer creating same target_dir.
        if let Err(e) = std::fs::rename(&staging_dir, &target_dir) {
            let _ = std::fs::remove_dir_all(&staging_dir);
            if !target_dir.exists() {
                return Err(CoreError::Registry(format!(
                    "failed to finalize plugin cache checkout: {e}"
                )));
            }
        }
        Ok(target_dir)
    }
}

async fn run_git(cwd: &Path, args: &[&str]) -> Result<()> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .await
        .map_err(|e| CoreError::Registry(format!("failed to spawn git: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CoreError::Registry(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or_default(),
            stderr.trim()
        )));
    }
    Ok(())
}

#[async_trait]
impl RegistryAdapter for MarketplaceRegistry {
    async fn reload(&self) -> Result<()> {
        let raw = self.fetch_index_json().await?;
        let parsed = MarketplaceIndex::parse_and_validate(&raw)?;
        let mut map = HashMap::new();
        for entry in parsed.plugins {
            map.insert(entry.id.clone(), entry);
        }
        let mut guard = self
            .index
            .write()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        *guard = map;
        Ok(())
    }

    async fn list(&self, query: Option<&str>) -> Result<Vec<PluginListing>> {
        let is_empty = self
            .index
            .read()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?
            .is_empty();
        if is_empty {
            let _ = self.reload().await;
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
        {
            let custom = self
                .custom_installed
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
            if let Some(found) = custom.get(plugin_id) {
                return Ok(found.clone());
            }
        }

        let entry = {
            let guard = self
                .index
                .read()
                .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
            guard.get(plugin_id).cloned()
        };

        let entry = match entry {
            Some(e) => e,
            None => {
                self.reload().await?;
                let guard = self
                    .index
                    .read()
                    .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
                guard
                    .get(plugin_id)
                    .cloned()
                    .ok_or_else(|| CoreError::PluginNotFound(plugin_id.to_string()))?
            }
        };

        let checkout_root = self
            .checkout_pinned_sha(&entry.repo_url, &entry.pinned_sha)
            .await?;
        let plugin_dir = match &entry.subdir {
            Some(sub) => checkout_root.join(validate_safe_relative_path(sub)?),
            None => checkout_root,
        };
        let loaded =
            load_plugin_from_dir(&plugin_dir, entry.verified, Some(entry.pinned_sha.clone()))?;
        if loaded.manifest.id != entry.id {
            return Err(CoreError::InvalidManifest(format!(
                "manifest id '{}' does not match marketplace index id '{}'",
                loaded.manifest.id, entry.id
            )));
        }
        Ok(loaded)
    }

    async fn install_custom_git(&self, repo_url: &str, pinned_sha: &str) -> Result<LoadedPlugin> {
        let checkout_root = self.checkout_pinned_sha(repo_url, pinned_sha).await?;
        let loaded = load_plugin_from_dir(&checkout_root, false, Some(pinned_sha.to_string()))?;
        let mut guard = self
            .custom_installed
            .write()
            .map_err(|e| CoreError::Registry(format!("lock poisoned: {e}")))?;
        guard.insert(loaded.manifest.id.clone(), loaded.clone());
        Ok(loaded)
    }
}

// ============================================================================
// 4. Composite / Multi-Registry
// ============================================================================

/// Chains multiple `RegistryAdapter` sources in priority order (first match wins).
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

    #[test]
    fn marketplace_rejects_floating_refs_and_short_shas() {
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
    fn manifest_validates_config_defaults_and_entry_traversal() {
        // Mismatched config default type (number for string field)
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

        // Path traversal in entry
        let bad_entry = sample_manifest_json("escape", "../secret.js");
        assert!(parse_and_validate_manifest(&bad_entry).is_err());

        // Valid manifest
        let ok = sample_manifest_json("greeter", "index.js");
        assert!(parse_and_validate_manifest(&ok).is_ok());
    }

    #[tokio::test]
    async fn local_folder_registry_loads_and_reloads() {
        let dir = tempdir().unwrap();
        let p_dir = dir.path().join("greeter");
        std::fs::create_dir_all(&p_dir).unwrap();
        std::fs::write(
            p_dir.join("plugin.json"),
            sample_manifest_json("greeter", "index.js"),
        )
        .unwrap();
        std::fs::write(p_dir.join("index.js"), "export default { v: 1 };").unwrap();

        let reg = LocalFolderRegistry::new(dir.path()).unwrap();
        assert_eq!(reg.list(None).await.unwrap().len(), 1);
        assert_eq!(
            reg.load("greeter").await.unwrap().source_js,
            "export default { v: 1 };"
        );

        // Update file on disk and reload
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

        // Listing should NOT invoke the lazy loader
        let list = reg.list(Some("util")).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // First load invokes loader; second load uses cache
        let loaded1 = reg.load("lazy").await.unwrap();
        let loaded2 = reg.load("lazy").await.unwrap();
        assert_eq!(loaded1.source_js, loaded2.source_js);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn marketplace_registry_checks_out_pinned_sha_from_local_git_repo() {
        let tmp = tempdir().unwrap();
        let repo_dir = tmp.path().join("remote-repo");
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::write(
            repo_dir.join("plugin.json"),
            sample_manifest_json("gitplug", "index.js"),
        )
        .unwrap();
        std::fs::write(repo_dir.join("index.js"), "// pinned v1").unwrap();

        // Initialize a real git repo and commit
        run_git(&repo_dir, &["init", "--quiet"]).await.unwrap();
        run_git(&repo_dir, &["config", "user.email", "test@example.com"])
            .await
            .unwrap();
        run_git(&repo_dir, &["config", "user.name", "Test"])
            .await
            .unwrap();
        run_git(&repo_dir, &["add", "."]).await.unwrap();
        run_git(&repo_dir, &["commit", "-m", "initial", "--quiet"])
            .await
            .unwrap();

        let rev_out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .await
            .unwrap();
        let sha = String::from_utf8(rev_out.stdout)
            .unwrap()
            .trim()
            .to_string();
        assert!(is_valid_pinned_sha(&sha));

        let repo_url = format!("file://{}", repo_dir.display());
        let index_json = json!({
            "version": 1,
            "plugins": [{
                "id": "gitplug",
                "name": "Git Plug",
                "version": "1.2.3",
                "description": "Loaded from pinned git commit",
                "repo_url": repo_url,
                "pinned_sha": sha,
                "verified": true
            }]
        })
        .to_string();

        let reg = MarketplaceRegistry::new(IndexSource::Inline(index_json), &cache_dir);
        let listed = reg.list(Some("pinned")).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "gitplug");

        let loaded = reg.load("gitplug").await.unwrap();
        assert_eq!(loaded.source_js, "// pinned v1");
        assert!(loaded.verified);
        assert_eq!(loaded.pinned_sha.as_deref(), Some(sha.as_str()));
    }
}
