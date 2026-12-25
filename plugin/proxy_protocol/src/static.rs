use super::*;

/// Process-wide [`ProxyProtocolPlugin`] singleton initialized once before server startup.
pub(crate) static GLOBAL_PROXY_PROTOCOL_PLUGIN: OnceLock<ProxyProtocolPlugin> = OnceLock::new();

/// Shared static attribute marker staging a malformed-header strict rejection.
pub(crate) static REJECT_MALFORMED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static attribute marker staging an untrusted-peer strict rejection.
pub(crate) static REJECT_UNTRUSTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();
