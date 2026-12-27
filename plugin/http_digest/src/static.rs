use super::*;

/// Process-wide compiled HTTP Digest engine initialized once via [`HttpDigestPlugin::init`].
pub(crate) static GLOBAL_HTTP_DIGEST_ENGINE: OnceLock<HttpDigestEngine> = OnceLock::new();

/// Monotonically incremented counter assigning each OS thread a stable telemetry stripe index.
pub(crate) static NEXT_STRIPE_ID: AtomicUsize = AtomicUsize::new(0);

/// Pre-cached `Arc` payload for [`DigestVerifyStatus::Skipped`] reports.
pub(crate) static REPORT_ARC_SKIPPED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for [`DigestVerifyStatus::Missing`] reports.
pub(crate) static REPORT_ARC_MISSING: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for verified SHA-256 `Content-Digest` reports.
pub(crate) static REPORT_ARC_VERIFIED_256_CD: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for verified SHA-512 `Content-Digest` reports.
pub(crate) static REPORT_ARC_VERIFIED_512_CD: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for verified SHA-256 `Repr-Digest` reports.
pub(crate) static REPORT_ARC_VERIFIED_256_RD: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for verified SHA-512 `Repr-Digest` reports.
pub(crate) static REPORT_ARC_VERIFIED_512_RD: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for failed `Content-Digest` reports.
pub(crate) static REPORT_ARC_FAILED_CD: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-cached `Arc` payload for failed `Repr-Digest` reports.
pub(crate) static REPORT_ARC_FAILED_RD: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Per-thread telemetry stripe index in `0..TELEMETRY_STRIPES`.
    pub(crate) static THREAD_STRIPE_IDX: usize =
        NEXT_STRIPE_ID.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPES - 1);
}
