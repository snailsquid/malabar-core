pub mod error;
pub mod persistence;
pub mod ports;
pub mod registry;
pub mod secrets;
pub mod types;

pub use error::{CoreError, Result};
pub use persistence::{MemoryPersistence, SqlitePersistence};
pub use ports::{
    AllowAllPolicy, PersistenceAdapter, PlatformAdapter, PolicyAdapter, RegistryAdapter,
};
pub use registry::{
    CompositeRegistry, IndexSource, LocalFolderRegistry, MarketplaceIndex, MarketplaceIndexEntry,
    MarketplaceRegistry, PreBundledRegistry, is_valid_pinned_sha, parse_and_validate_manifest,
    validate_manifest,
};
pub use secrets::{SecretBox, mask_secret};
pub use types::*;
