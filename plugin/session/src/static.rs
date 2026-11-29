use super::*;

/// Global process-wide [`SessionPlugin`] singleton initialized via [`SessionPlugin::init`].
pub(crate) static SESSION_PLUGIN: OnceLock<SessionPlugin> = OnceLock::new();

/// Lock-free monotonic counter feeding high-entropy session ID generation.
pub(crate) static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Process-unique seed initialized once on first session ID generation.
pub(crate) static SESSION_SEED: OnceLock<u64> = OnceLock::new();

/// Shared immutable empty session attribute map reused across anonymous and destroyed sessions.
pub(crate) static EMPTY_SESSION_VALUES: OnceLock<Arc<HashMap<String, String>>> = OnceLock::new();
