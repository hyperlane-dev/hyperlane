use super::*;

/// Process-wide [`ProxyProtocolPlugin`] singleton initialized once before server startup.
pub(crate) static GLOBAL_PROXY_PROTOCOL_PLUGIN: OnceLock<ProxyProtocolPlugin> = OnceLock::new();

/// Shared static attribute marker staging a malformed-header strict rejection.
pub(crate) static REJECT_MALFORMED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Shared static attribute marker staging an untrusted-peer strict rejection.
pub(crate) static REJECT_UNTRUSTED_MARKER: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Monotonic stripe allocator assigning each worker thread a dedicated metric cache line.
pub(crate) static PROXY_PROTOCOL_NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per-thread metric stripe index (`0..PROXY_PROTOCOL_METRIC_STRIPES`) eliminating cross-core cache-line bouncing.
    pub(crate) static PROXY_PROTOCOL_THREAD_STRIPE: usize =
        PROXY_PROTOCOL_NEXT_STRIPE.fetch_add(1, Ordering::Relaxed)
            & (PROXY_PROTOCOL_METRIC_STRIPES - 1);
}
