use super::*;

/// Process-wide singleton holding the active [`CsrfPlugin`] instance.
pub(crate) static CSRF_PLUGIN: OnceLock<CsrfPlugin> = OnceLock::new();

/// Shared marker indicating [`CsrfRequestHook::try_handle_sync`] staged a rejection.
pub(crate) static CSRF_REJECT_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared marker indicating the incoming request already carried a valid CSRF cookie.
pub(crate) static CSRF_COOKIE_VALID_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Monotonic nonce entropy counter for issuing unique CSRF tokens without syscalls.
pub(crate) static CSRF_TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Process-wide monotonic nanosecond anchor eliminating per-token `SystemTime::now()` syscalls.
pub(crate) static CSRF_CLOCK_ANCHOR: OnceLock<CsrfClockAnchor> = OnceLock::new();

/// Preallocated static attribute handles for all six [`CsrfOutcome`] variants.
pub(crate) static CSRF_OUTCOME_ATTRS: OnceLock<[ArcAnySendSync; 6]> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated metric cache line.
pub(crate) static CSRF_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread metric stripe index (`0..CSRF_METRIC_STRIPES`) eliminating cross-core cache-line bouncing.
    pub(crate) static CSRF_THREAD_STRIPE: usize =
        CSRF_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (CSRF_METRIC_STRIPES - 1);
}
