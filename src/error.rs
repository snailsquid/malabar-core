use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("plugin not found: {0}")]
    PluginNotFound(String),

    #[error("invalid plugin manifest: {0}")]
    InvalidManifest(String),

    #[error("capability missing: {0}")]
    CapabilityMissing(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("invalid config: {0}")]
    InvalidConfig(String),

    #[error("secret crypto error: {0}")]
    SecretError(String),

    #[error("persistence error: {0}")]
    Persistence(String),

    #[error("registry error: {0}")]
    Registry(String),

    #[error("platform adapter error: {0}")]
    Platform(String),

    #[error("plugin execution timed out after {0}ms")]
    PluginTimeout(u64),

    #[error("plugin execution error: {0}")]
    PluginRuntime(String),

    #[error("http blocked: {0}")]
    HttpBlocked(String),

    #[error("http request error: {0}")]
    HttpRequest(String),

    #[error("invalid schedule: {0}")]
    InvalidSchedule(String),
}
