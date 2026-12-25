use super::*;

/// Process-wide singleton holding the active [`CsrfPlugin`] instance.
pub(crate) static CSRF_PLUGIN: OnceLock<CsrfPlugin> = OnceLock::new();

/// Shared marker indicating [`CsrfRequestHook::try_handle_sync`] staged a rejection.
pub(crate) static CSRF_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared marker indicating the incoming request already carried a valid CSRF cookie.
pub(crate) static CSRF_COOKIE_VALID_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Monotonic nonce entropy counter for issuing unique CSRF tokens without syscalls.
pub(crate) static CSRF_TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Preallocated static attribute handles for all six [`CsrfOutcome`] variants.
pub(crate) static CSRF_OUTCOME_ATTRS: OnceLock<[ArcAnySendSync; 6]> = OnceLock::new();
