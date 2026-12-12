pub mod error;
pub mod http_guard;
pub mod persistence;
pub mod ports;
pub mod registry;
pub mod runtime;
pub mod secrets;
pub mod types;

pub use error::{CoreError, Result};
pub use http_guard::{
    HttpGuard, HttpRequest, HttpResponse, check_domain_allowlist, is_blocked_hostname,
    is_blocked_ip,
};
pub use persistence::{MemoryPersistence, SqlitePersistence};
pub use ports::{
    AllowAllPolicy, PersistenceAdapter, PlatformAdapter, PolicyAdapter, RegistryAdapter,
};
pub use registry::{
    CompositeRegistry, IndexSource, LocalFolderRegistry, MarketplaceIndex, MarketplaceIndexEntry,
    MarketplaceRegistry, PreBundledRegistry, is_valid_pinned_sha, parse_and_validate_manifest,
    validate_manifest,
};
pub use runtime::{
    BindSessionOptions, InvocationContext, PluginHostBridge, PluginInvocation, PluginRuntime,
    ReplyOptions, SenderMeta,
};
pub use secrets::{SecretBox, mask_secret};
pub use types::*;
