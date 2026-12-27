/// Context attribute key storing the active circuit-breaker tracking token.
pub const ATTR_CIRCUIT_BREAKER_TOKEN: &str = "hyperlane_plugin_circuit_breaker_token";

/// Default failure-rate threshold (`0.5` = 50% failures open the circuit).
pub const DEFAULT_FAILURE_RATE_THRESHOLD: f64 = 0.5;

/// Default minimum requests in the sliding window before evaluating the failure rate.
pub const DEFAULT_MINIMUM_REQUESTS: u64 = 20;

/// Default sliding-window duration in milliseconds (10 seconds).
pub const DEFAULT_WINDOW_MS: u64 = 10_000;

/// Default number of atomic buckets partitioning the sliding window ring.
pub const DEFAULT_BUCKET_COUNT: usize = 10;

/// Default cooldown duration in milliseconds while the circuit stays `Open` (30 seconds).
pub const DEFAULT_OPEN_DURATION_MS: u64 = 30_000;

/// Default maximum concurrent probe requests admitted while `HalfOpen`.
pub const DEFAULT_HALF_OPEN_MAX_PROBES: u32 = 3;

/// Default consecutive probe successes required to close a `HalfOpen` circuit.
pub const DEFAULT_HALF_OPEN_SUCCESS_THRESHOLD: u32 = 2;

/// Default `Retry-After` header value in seconds on open-circuit `503` responses.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 5;

/// Default response body emitted when a circuit is open.
pub const DEFAULT_OPEN_BODY: &[u8] = b"Circuit Open";

/// Default `Content-Type` header emitted on open-circuit `503` responses.
pub const DEFAULT_OPEN_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Atomic state tag representing [`CircuitState::Closed`].
pub(crate) const STATE_CLOSED: u8 = 0;

/// Preformatted internal map key for zero-allocation lookup of half-open probe tokens.
pub(crate) const ATTR_CIRCUIT_BREAKER_TOKEN_MAP_KEY: &str =
    "External(\"hyperlane_plugin_circuit_breaker_token\")";

/// Private context map key stashing a rejected breaker slot index across `try_handle_sync -> handle`.
pub(crate) const ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY: &str =
    "__hyperlane_plugin_circuit_breaker_reject";

/// Maximum per-breaker cache-line stripes used for sliding-window counters (power of two).
pub(crate) const WINDOW_MAX_STRIPES: usize = 32;

/// Medium stripe count used when a breaker configures more than 64 ring buckets.
pub(crate) const WINDOW_MID_STRIPES: usize = 16;

/// Minimum stripe count used when a breaker configures more than 256 ring buckets.
pub(crate) const WINDOW_MIN_STRIPES: usize = 8;

/// Bucket count threshold above which stripe count scales down to [`WINDOW_MID_STRIPES`].
pub(crate) const WINDOW_MID_BUCKET_THRESHOLD: usize = 64;

/// Bucket count threshold above which stripe count scales down to [`WINDOW_MIN_STRIPES`].
pub(crate) const WINDOW_MIN_BUCKET_THRESHOLD: usize = 256;

/// Atomic state tag representing [`CircuitState::Open`].
pub(crate) const STATE_OPEN: u8 = 1;

/// Atomic state tag representing [`CircuitState::HalfOpen`].
pub(crate) const STATE_HALF_OPEN: u8 = 2;

/// Minimum HTTP status code treated as a server failure by the default predicate (`500`).
pub(crate) const DEFAULT_FAILURE_STATUS_MIN: usize = 500;

/// Debug placeholder printed for custom failure-status predicate closures.
pub(crate) const DEBUG_FAILURE_PREDICATE: &str = "<StatusPredicate>";

/// Milliseconds per second used for fast 64-bit elapsed timestamp conversion.
pub(crate) const MILLIS_PER_SECOND: u64 = 1_000;

/// Upper bound (`2^62`) below which precomputed 64-bit reciprocal division is exact.
pub(crate) const FAST_DIV_MAX: u64 = 1u64 << 62;

/// Debug struct label rendered for [`BreakerRule`].
pub(crate) const DEBUG_BREAKER_RULE: &str = "BreakerRule";

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Maximum attribute map capacity scanned linearly to avoid SipHash overhead.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum non-root prefix count scanned linearly before enabling 256-bucket CSR first-byte indexing.
pub(crate) const PREFIX_CSR_THRESHOLD: usize = 4;

/// Number of CSR bucket boundary offsets (`256 + 1`).
pub(crate) const PREFIX_CSR_OFFSETS_LEN: usize = 257;
