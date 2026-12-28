/// Context attribute key storing the per-request [`GracefulDrainSummary`](crate::GracefulDrainSummary).
pub const ATTR_GRACEFUL_DRAIN_SUMMARY: &str = "hyperlane.graceful_drain.summary";

/// Response header name advertising the active drain lifecycle state.
pub const HEADER_X_DRAIN_STATE: &str = "x-drain-state";

/// Diagnostic response header name advertising the per-request drain decision outcome.
pub const HEADER_X_GRACEFUL_DRAIN: &str = "x-graceful-drain";

/// Default `Retry-After` header value in seconds emitted on `503` drain rejections.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 30;

/// Default soft-drain window in milliseconds before optional automatic escalation to hard drain (`0` disables auto-escalation).
pub const DEFAULT_SOFT_DRAIN_DURATION_MS: u64 = 0;

/// Default HTTP status code emitted when rejecting new requests during hard drain or drained phases.
pub const DEFAULT_HARD_DRAIN_STATUS: usize = 503;

/// Default `Content-Type` header emitted on hard-drain rejection responses.
pub const DEFAULT_DRAIN_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted on hard-drain rejection responses.
pub const DEFAULT_DRAIN_REJECT_BODY: &[u8] =
    br#"{"error":"service_draining","message":"server is gracefully draining"}"#;

/// Default header name carrying an optional in-flight or operator drain bypass token.
pub const DEFAULT_BYPASS_HEADER: &str = "x-drain-bypass";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping monotonic thread counters into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum exact exempt path count scanned linearly before indexing into `HashSetXxHash3_64`.
pub(crate) const LINEAR_SET_THRESHOLD: usize = 8;

/// Maximum map capacity scanned linearly to avoid SipHash on small header/attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Nanoseconds per millisecond conversion constant for monotonic deadline tracking.
pub(crate) const NANOS_PER_MS: u64 = 1_000_000;

/// Default Kubernetes rolling-termination soft drain window in milliseconds (15 seconds).
pub(crate) const K8S_SOFT_DRAIN_DURATION_MS: u64 = 15_000;

/// Default zero-downtime rolling-deploy soft drain window in milliseconds (30 seconds).
pub(crate) const ROLLING_SOFT_DRAIN_DURATION_MS: u64 = 30_000;

/// Maximum permitted byte length for configured path patterns.
pub(crate) const MAX_PATH_LEN: usize = 1024;

/// Maximum permitted byte length for configured header names and bypass tokens.
pub(crate) const MAX_HEADER_LEN: usize = 256;

/// Internal atomic encoding for [`crate::DrainPhase::Serving`].
pub(crate) const PHASE_SERVING: u8 = 0;

/// Internal atomic encoding for [`crate::DrainPhase::SoftDraining`].
pub(crate) const PHASE_SOFT_DRAINING: u8 = 1;

/// Internal atomic encoding for [`crate::DrainPhase::HardDraining`].
pub(crate) const PHASE_HARD_DRAINING: u8 = 2;

/// Internal atomic encoding for [`crate::DrainPhase::Drained`].
pub(crate) const PHASE_DRAINED: u8 = 3;

/// Low 2-bit mask extracting the packed [`crate::DrainPhase`] from `phase_epoch`.
pub(crate) const PACKED_PHASE_MASK: u64 = 0x3;

/// Bit shift locating the 62-bit monotonic epoch inside `phase_epoch`.
pub(crate) const PACKED_EPOCH_SHIFT: u32 = 2;

/// Formatted `Context` external attribute key matching `Context::set_attribute(ATTR_GRACEFUL_DRAIN_SUMMARY, ...)`.
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.graceful_drain.summary\")";

/// Internal context map key for the reusable keep-alive rejection [`crate::GracefulDrainSlot`].
pub(crate) const ATTR_SLOT_MAP_KEY: &str = "hyperlane.graceful_drain.slot";

/// Canonical string label for [`crate::DrainPhase::Serving`].
pub(crate) const LABEL_PHASE_SERVING: &str = "serving";

/// Canonical string label for [`crate::DrainPhase::SoftDraining`].
pub(crate) const LABEL_PHASE_SOFT_DRAINING: &str = "soft-draining";

/// Canonical string label for [`crate::DrainPhase::HardDraining`].
pub(crate) const LABEL_PHASE_HARD_DRAINING: &str = "hard-draining";

/// Canonical string label for [`crate::DrainPhase::Drained`].
pub(crate) const LABEL_PHASE_DRAINED: &str = "drained";

/// Canonical string label for [`crate::DrainOutcome::Serving`].
pub(crate) const LABEL_OUTCOME_SERVING: &str = "serving";

/// Canonical string label for [`crate::DrainOutcome::SoftDrainAllowed`].
pub(crate) const LABEL_OUTCOME_SOFT_DRAIN_ALLOWED: &str = "soft-drain-allowed";

/// Canonical string label for [`crate::DrainOutcome::ExemptBypass`].
pub(crate) const LABEL_OUTCOME_EXEMPT_BYPASS: &str = "exempt-bypass";

/// Canonical string label for [`crate::DrainOutcome::BypassTokenAllowed`].
pub(crate) const LABEL_OUTCOME_BYPASS_TOKEN_ALLOWED: &str = "bypass-token-allowed";

/// Canonical string label for [`crate::DrainOutcome::MonitoredReject`].
pub(crate) const LABEL_OUTCOME_MONITORED_REJECT: &str = "monitored-reject";

/// Canonical string label for [`crate::DrainOutcome::HardDrainRejected`].
pub(crate) const LABEL_OUTCOME_HARD_DRAIN_REJECTED: &str = "hard-drain-rejected";

/// Canonical string label for [`crate::DrainOutcome::DrainedRejected`].
pub(crate) const LABEL_OUTCOME_DRAINED_REJECTED: &str = "drained-rejected";

/// Canonical string label for [`crate::DrainOutcome::Disabled`].
pub(crate) const LABEL_OUTCOME_DISABLED: &str = "disabled";

/// Method bitmask bit for `GET`.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bitmask bit for `HEAD`.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bitmask bit for `OPTIONS`.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 2;

/// Method bitmask bit for `TRACE`.
pub(crate) const METHOD_BIT_TRACE: u16 = 1 << 3;

/// Method bitmask bit for `POST`.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 4;

/// Method bitmask bit for `PUT`.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 5;

/// Method bitmask bit for `DELETE`.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 6;

/// Method bitmask bit for `PATCH`.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 7;

/// Method bitmask bit for `CONNECT`.
pub(crate) const METHOD_BIT_CONNECT: u16 = 1 << 8;

/// Canonical `Connection` header value signaling HTTP/1.1 keep-alive pool recycling.
pub(crate) const VALUE_CONNECTION_CLOSE: &str = "close";

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Forward-slash byte delimiter for segment-bounded path matching.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Horizontal tab byte allowed in HTTP header values.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// Printable ASCII lower bound (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Minimum allowed HTTP error status code for drain rejections (`400`).
pub(crate) const MIN_REJECT_STATUS: usize = 400;

/// Maximum allowed HTTP error status code for drain rejections (`599`).
pub(crate) const MAX_REJECT_STATUS: usize = 599;

/// Default Kubernetes health probe paths exempted by enterprise presets.
pub(crate) const DEFAULT_EXEMPT_PROBES: [&str; 3] = ["/healthz", "/readyz", "/metrics"];

/// RFC 9110 `tchar` punctuation symbol bytes permitted in HTTP header names.
pub(crate) const HEADER_TCHAR_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";

/// RFC 9110 `tchar` 256-entry lookup table for `O(1)` header name validation.
pub(crate) const HEADER_TCHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        if ch.is_ascii_alphanumeric() {
            table[b] = true;
        }
        b += 1;
    }
    let mut i: usize = 0;
    while i < HEADER_TCHAR_SYMBOLS.len() {
        table[HEADER_TCHAR_SYMBOLS[i] as usize] = true;
        i += 1;
    }
    table
};
