use super::*;

/// Secret string wrapper that always renders `[REDACTED]` in `Debug` and `Display`.
#[derive(Clone, Eq, PartialEq)]
pub struct SecretValue {
    /// Raw secret text accessible only via [`SecretValue::expose`].
    pub(crate) inner: String,
}

/// Layered environment configuration loader and `HYPERLANE_*` [`ServerConfig`] builder.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EnvPlugin {
    /// Optional prefix prepended automatically during key lookups (for example `"HYPERLANE_"`).
    pub(crate) prefix: String,
    /// Layered O(1) key-value store (`.env` defaults merged with OS env and explicit overrides).
    pub(crate) values: HashMapXxHash3_64<String, String>,
}
