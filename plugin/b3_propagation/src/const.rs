/// Canonical lowercase Zipkin B3 single header name (`"b3"`).
pub const B3_HEADER_SINGLE: &str = "b3";

/// Canonical lowercase Zipkin B3 trace identifier header name (`"x-b3-traceid"`).
pub const B3_HEADER_TRACE_ID: &str = "x-b3-traceid";

/// Canonical lowercase Zipkin B3 span identifier header name (`"x-b3-spanid"`).
pub const B3_HEADER_SPAN_ID: &str = "x-b3-spanid";

/// Canonical lowercase Zipkin B3 parent span identifier header name (`"x-b3-parentspanid"`).
pub const B3_HEADER_PARENT_SPAN_ID: &str = "x-b3-parentspanid";

/// Canonical lowercase Zipkin B3 sampled decision header name (`"x-b3-sampled"`).
pub const B3_HEADER_SAMPLED: &str = "x-b3-sampled";

/// Canonical lowercase Zipkin B3 debug flags header name (`"x-b3-flags"`).
pub const B3_HEADER_FLAGS: &str = "x-b3-flags";

/// Canonical wire-cased Zipkin B3 single response header name (`"b3"`).
pub const B3_WIRE_SINGLE: &str = "b3";

/// Canonical wire-cased Zipkin B3 trace identifier response header name (`"X-B3-TraceId"`).
pub const B3_WIRE_TRACE_ID: &str = "X-B3-TraceId";

/// Canonical wire-cased Zipkin B3 span identifier response header name (`"X-B3-SpanId"`).
pub const B3_WIRE_SPAN_ID: &str = "X-B3-SpanId";

/// Canonical wire-cased Zipkin B3 parent span identifier response header name (`"X-B3-ParentSpanId"`).
pub const B3_WIRE_PARENT_SPAN_ID: &str = "X-B3-ParentSpanId";

/// Canonical wire-cased Zipkin B3 sampled response header name (`"X-B3-Sampled"`).
pub const B3_WIRE_SAMPLED: &str = "X-B3-Sampled";

/// Canonical wire-cased Zipkin B3 debug flags response header name (`"X-B3-Flags"`).
pub const B3_WIRE_FLAGS: &str = "X-B3-Flags";

/// Canonical lowercase W3C Trace Context `traceparent` header name (`"traceparent"`).
pub const HEADER_TRACEPARENT: &str = "traceparent";

/// [`Context`](hyperlane::Context) attribute key storing the active [`B3Context`](crate::B3Context).
pub const ATTR_B3_CONTEXT: &str = "hyperlane.b3_propagation.context";

/// Length in ASCII hex characters of a 64-bit B3 trace identifier (`16`).
pub const B3_TRACE_ID_64_LEN: usize = 16;

/// Length in ASCII hex characters of a 128-bit B3 trace identifier (`32`).
pub const B3_TRACE_ID_128_LEN: usize = 32;

/// Length in ASCII hex characters of a 64-bit B3 span identifier (`16`).
pub const B3_SPAN_ID_LEN: usize = 16;

/// Maximum valid sampling rate in basis points (`10_000` = 100.00%).
pub const B3_MAX_SAMPLING_BPS: u16 = 10_000;

/// Default plain-text `400 Bad Request` body emitted when [`B3InvalidPolicy::Enforce`](crate::B3InvalidPolicy::Enforce) rejects malformed B3 headers.
pub const DEFAULT_B3_REJECT_BODY: &str = "Invalid B3 trace propagation header";

/// Preformatted internal [`Context`](hyperlane::Context) map key for zero-allocation reuse of [`B3Context`](crate::B3Context).
pub(crate) const ATTR_B3_CONTEXT_MAP_KEY: &str = "External(\"hyperlane.b3_propagation.context\")";

/// Preformatted internal [`Context`](hyperlane::Context) map key stashing an enforce-mode rejection marker across sync-to-async handoff.
pub(crate) const ATTR_B3_REJECT_MAP_KEY: &str = "External(\"hyperlane.b3_propagation.rejected\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Stack buffer capacity in bytes for zero-allocation B3 single-header and W3C `traceparent` assembly.
pub(crate) const B3_SINGLE_STACK_CAP: usize = 96;

/// Canonical fixed byte length of a W3C `traceparent` header (`00-<32>-<16>-<2>` = 55 bytes).
pub(crate) const TRACEPARENT_LEN: usize = 55;

/// Threshold above which exact exempt paths switch from linear scan to `HashSetXxHash3_64`.
pub(crate) const EXACT_SET_THRESHOLD: usize = 4;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Sixteen ASCII zero bytes used when left-padding 64-bit trace IDs to 128-bit.
pub(crate) const B3_ZERO_PAD_16: &[u8; 16] = b"0000000000000000";

/// W3C `traceparent` version prefix (`"00-"`).
pub(crate) const W3C_VERSION_PREFIX: &[u8; 3] = b"00-";

/// W3C `traceparent` sampled suffix (`"-01"`).
pub(crate) const W3C_FLAGS_SAMPLED: &[u8; 3] = b"-01";

/// W3C `traceparent` unsampled suffix (`"-00"`).
pub(crate) const W3C_FLAGS_UNSAMPLED: &[u8; 3] = b"-00";

/// ASCII `'0'` byte constant.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII `'1'` byte constant.
pub(crate) const BYTE_ONE: u8 = b'1';

/// ASCII `'d'` byte constant representing B3 debug sampling state.
pub(crate) const BYTE_DEBUG: u8 = b'd';

/// ASCII `'-'` separator byte constant.
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII `'/'` path segment boundary byte constant.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// B3 multi-header `"0"` value literal.
pub(crate) const B3_VAL_ZERO: &str = "0";

/// B3 multi-header `"1"` value literal.
pub(crate) const B3_VAL_ONE: &str = "1";

/// B3 multi-header `"true"` boolean sampled literal.
pub(crate) const B3_VAL_TRUE: &str = "true";

/// B3 multi-header `"false"` boolean sampled literal.
pub(crate) const B3_VAL_FALSE: &str = "false";

/// SplitMix64 increment constant.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// Lowercase hexadecimal ASCII digit lookup table.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const HEX_LOWER_LUT: &[u8; 16] = b"0123456789abcdef";

/// Error message prefix for invalid sampling rates (`> 10_000`).
pub(crate) const ERR_INVALID_SAMPLING_BPS_PREFIX: &str =
    "invalid B3 sampling rate in basis points (expected 0..=10000): ";

/// Error message prefix for invalid route path prefixes.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid B3 propagation path: ";

/// Error message when [`B3PropagationPlugin::init`](crate::B3PropagationPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "B3 propagation plugin already initialized";
