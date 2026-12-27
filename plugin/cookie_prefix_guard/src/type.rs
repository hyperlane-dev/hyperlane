use super::*;

/// Outcome of inspecting inbound request `Cookie` headers: `Ok(Status)` on sync completion, or `Err(Option<Arc<[u8]>>)` on rejection.
pub(crate) type RequestGuardOutcome = Result<Status, Option<Arc<[u8]>>>;

/// Per-header outbound `Set-Cookie` telemetry deltas: `(http_only_added, secure_added, same_site_added, domain_stripped, path_fixed)`.
pub(crate) type SetCookieHardeningCounts = (u64, u64, u64, u64, u64);

/// Combined evaluation result for one outbound `Set-Cookie` header: `(decision, prefix_violated, counts)`.
pub(crate) type SetCookieEvalResult = (SetCookieDecision, bool, SetCookieHardeningCounts);

/// Result of parsing a single `Cookie` header value: `(host_seen, secure_seen, insecure_violations, malformed_violations, last_violation, any_stripped, rebuilt)`.
pub(crate) type CookieHeaderScanResult = (
    u32,
    u32,
    u32,
    u32,
    Option<CookiePrefixViolationKind>,
    bool,
    Option<String>,
);
