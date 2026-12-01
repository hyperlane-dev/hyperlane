use super::*;

/// Cache map of custom-CA rustls configurations keyed by `(root_fingerprint, enable_h2)`.
pub(crate) type CustomTlsConfigMap = HashMap<(u64, bool), Arc<ClientConfig>>;
