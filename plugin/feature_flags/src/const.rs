/// Default HTTP response header carrying evaluated feature flag assignments.
pub const DEFAULT_FEATURE_FLAGS_HEADER: &str = "x-feature-flags";

/// Default HTTP request header carrying the sticky rollout subject key.
pub const DEFAULT_SUBJECT_HEADER: &str = "x-user-id";

/// Default fallback cookie name carrying the sticky rollout subject key.
pub const DEFAULT_SUBJECT_COOKIE: &str = "ff_subject";

/// Default subject key used when neither header nor cookie provides one.
pub const DEFAULT_FALLBACK_SUBJECT: &str = "anonymous";

/// Default HTTP status code emitted when a required route gate flag is disabled.
pub const DEFAULT_GATE_STATUS: usize = 404;

/// Default `Content-Type` header emitted on route gate rejections.
pub const DEFAULT_GATE_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted on route gate rejections.
pub const DEFAULT_GATE_BODY: &[u8] = b"Feature disabled";

/// Context attribute key storing the per-request [`super::FeatureFlagEvaluations`].
pub const ATTR_FEATURE_FLAGS: &str = "hyperlane.feature_flags.evaluations";

/// Total rollout basis points representing 100.00% traffic exposure.
pub const ROLLOUT_BASIS_POINTS: u32 = 10_000;

/// Default variant label when a flag evaluates to enabled without explicit weighted arms.
pub const DEFAULT_VARIANT_ON: &str = "on";

/// Default variant label when a flag evaluates to disabled.
pub const DEFAULT_VARIANT_OFF: &str = "off";

/// Number of cache-line-aligned per-thread telemetry counter stripes (power of two).
pub(crate) const FEATURE_FLAGS_METRIC_STRIPES: usize = 32;

/// Internal context attribute key storing a staged route gate index for async wire flush.
pub(crate) const ATTR_FEATURE_FLAGS_GATE_PENDING: &str = "hyperlane.feature_flags.gate_pending";

/// Preformatted `Context` map key matching `Context::set_attribute(ATTR_FEATURE_FLAGS, ...)`.
pub(crate) const ATTR_FEATURE_FLAGS_MAP_KEY: &str =
    "External(\"hyperlane.feature_flags.evaluations\")";

/// Maximum allowlist/blocklist length scanned linearly before upgrading to `HashSetXxHash3_64`.
pub(crate) const SUBJECT_LIST_SMALL_MAX: usize = 8;

/// Maximum attribute map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer size in bytes for zero-allocation feature-flags summary response header formatting.
pub(crate) const STACK_HEADER_BUF_CAP: usize = 512;

/// Canonical `FlagReason` label for global kill-switch overrides.
pub(crate) const REASON_KILL_SWITCH: &str = "kill_switch";

/// Canonical `FlagReason` label for exact subject blocklist matches.
pub(crate) const REASON_BLOCKLIST: &str = "blocklist";

/// Canonical `FlagReason` label for exact subject allowlist matches.
pub(crate) const REASON_ALLOWLIST: &str = "allowlist";

/// Canonical `FlagReason` label for matched targeting rules.
pub(crate) const REASON_RULE: &str = "rule";

/// Canonical `FlagReason` label for deterministic rollout bucketing.
pub(crate) const REASON_ROLLOUT: &str = "rollout";

/// Canonical `FlagReason` label for default disabled state.
pub(crate) const REASON_DEFAULT: &str = "default";

/// Canonical `FlagReason` label for unknown flag names.
pub(crate) const REASON_NOT_FOUND: &str = "not_found";

/// Domain separator between flag name and subject key for rollout bucketing.
pub(crate) const ROLLOUT_HASH_SEP: &[u8] = b":rollout:";

/// Domain separator between flag name and subject key for independent variant bucketing.
pub(crate) const VARIANT_HASH_SEP: &[u8] = b":variant:";

/// Prebuilt HTTP/1.1 wire response status-line prefix.
pub(crate) const HTTP11_WIRE_PREFIX: &str = "HTTP/1.1 ";

/// Prebuilt HTTP/1.1 wire `Content-Type` header prefix.
pub(crate) const WIRE_HEADER_CONTENT_TYPE: &str = "\r\ncontent-type: ";

/// Prebuilt HTTP/1.1 wire `Content-Length` header prefix.
pub(crate) const WIRE_HEADER_CONTENT_LENGTH: &str = "\r\ncontent-length: ";

/// Prebuilt HTTP/1.1 wire `Cache-Control: no-store` header and header terminator.
pub(crate) const WIRE_HEADER_TAIL: &str = "\r\ncache-control: no-store\r\n\r\n";

/// SWAR low-bit lane constant for 8-byte delimiter scanning.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane constant for 8-byte delimiter scanning.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
