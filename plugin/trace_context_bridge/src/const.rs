/// Context attribute key storing the resolved [`TraceContextSummary`](crate::TraceContextSummary).
pub const ATTR_TRACE_CONTEXT_BRIDGE: &str = "hyperlane.trace_context_bridge.summary";

/// Canonical lowercase W3C `traceparent` HTTP header name.
pub const HEADER_TRACEPARENT: &str = "traceparent";

/// Canonical lowercase W3C `tracestate` HTTP header name.
pub const HEADER_TRACESTATE: &str = "tracestate";

/// Canonical lowercase Zipkin B3 single-header name.
pub const HEADER_B3: &str = "b3";

/// Canonical lowercase Zipkin B3 multi-header trace ID name.
pub const HEADER_B3_TRACE_ID: &str = "x-b3-traceid";

/// Canonical lowercase Zipkin B3 multi-header span ID name.
pub const HEADER_B3_SPAN_ID: &str = "x-b3-spanid";

/// Canonical lowercase Zipkin B3 multi-header sampled flag name.
pub const HEADER_B3_SAMPLED: &str = "x-b3-sampled";

/// Canonical lowercase Zipkin B3 multi-header debug flags name.
pub const HEADER_B3_FLAGS: &str = "x-b3-flags";

/// Canonical lowercase AWS X-Ray trace header name.
pub const HEADER_AWS_XRAY: &str = "x-amzn-trace-id";

/// Canonical lowercase GCP Cloud Trace header name.
pub const HEADER_GCP_TRACE: &str = "x-cloud-trace-context";

/// Canonical lowercase Datadog trace ID header name.
pub const HEADER_DATADOG_TRACE_ID: &str = "x-datadog-trace-id";

/// Canonical lowercase Datadog parent span ID header name.
pub const HEADER_DATADOG_PARENT_ID: &str = "x-datadog-parent-id";

/// Canonical lowercase Datadog sampling priority header name.
pub const HEADER_DATADOG_SAMPLING_PRIORITY: &str = "x-datadog-sampling-priority";

/// Default response trace ID echo header name.
pub const DEFAULT_TRACE_ID_HEADER: &str = "x-trace-id";

/// Diagnostic response header naming the inbound trace format and sampling outcome.
pub const HEADER_TRACE_BRIDGE_SOURCE: &str = "x-trace-bridge-source";

/// Maximum sampling basis points (`10_000` = 100.00%).
pub const MAX_SAMPLE_RATE_BPS: u16 = 10_000;

/// Default maximum `tracestate` list members per W3C Trace Context Level 1 (`32`).
pub const DEFAULT_MAX_TRACESTATE_MEMBERS: usize = 32;

/// Default maximum `tracestate` header byte length per W3C Trace Context Level 1 (`512`).
pub const DEFAULT_MAX_TRACESTATE_BYTES: usize = 512;

/// Bitmask flag enabling W3C `traceparent` / `tracestate` emission.
pub const FORMAT_MASK_W3C: u8 = 1 << 0;

/// Bitmask flag enabling Zipkin B3 single-header (`b3`) emission.
pub const FORMAT_MASK_B3_SINGLE: u8 = 1 << 1;

/// Bitmask flag enabling Zipkin B3 multi-header (`X-B3-*`) emission.
pub const FORMAT_MASK_B3_MULTI: u8 = 1 << 2;

/// Bitmask flag enabling AWS X-Ray (`X-Amzn-Trace-Id`) emission.
pub const FORMAT_MASK_AWS_XRAY: u8 = 1 << 3;

/// Bitmask flag enabling GCP Cloud Trace (`X-Cloud-Trace-Context`) emission.
pub const FORMAT_MASK_GCP: u8 = 1 << 4;

/// Bitmask flag enabling Datadog (`x-datadog-*`) emission.
pub const FORMAT_MASK_DATADOG: u8 = 1 << 5;

/// Bitmask covering all six supported wire formats.
pub const FORMAT_MASK_ALL: u8 = FORMAT_MASK_W3C
    | FORMAT_MASK_B3_SINGLE
    | FORMAT_MASK_B3_MULTI
    | FORMAT_MASK_AWS_XRAY
    | FORMAT_MASK_GCP
    | FORMAT_MASK_DATADOG;

/// Preformatted internal attribute map key for [`ATTR_TRACE_CONTEXT_BRIDGE`].
pub(crate) const ATTR_TRACE_CONTEXT_BRIDGE_MAP_KEY: &str =
    "External(\"hyperlane.trace_context_bridge.summary\")";

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping worker IDs into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum hash map capacity eligible for zero-SipHash linear scanning.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Threshold above which exact excluded paths promote from linear scan to `HashSetXxHash3_64`.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Exact byte length of a canonical W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
pub(crate) const W3C_TRACEPARENT_LEN: usize = 55;

/// Exact byte length of a canonical Zipkin B3 single header (`<32hex>-<16hex>-<0|1>`).
pub(crate) const B3_SINGLE_LEN: usize = 51;

/// Exact byte length of a canonical AWS X-Ray header (`Root=1-<8>-<24>;Parent=<16>;Sampled=<0|1>`).
pub(crate) const AWS_XRAY_WIRE_LEN: usize = 74;

/// Maximum stack buffer capacity for GCP Cloud Trace header formatting (`32 + 1 + 20 + 4 = 57 <= 64`).
pub(crate) const GCP_STACK_CAP: usize = 64;

/// Maximum stack buffer capacity for AWS X-Ray header formatting (`74 <= 80`).
pub(crate) const AWS_XRAY_STACK_CAP: usize = 80;

/// Maximum stack buffer capacity for unsigned 64-bit decimal formatting (`20` digits).
pub(crate) const U64_DEC_STACK_CAP: usize = 20;

/// Lowercase ASCII hex digit alphabet for NEON table lookups.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Two-character lowercase hexadecimal lookup table for fast scalar/tail encoding.
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"\
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// Case-insensitive ASCII hex decode table (`0..=15` for `0-9a-fA-F`, `0xFF` otherwise).
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0xFF; 256];
    let mut b: usize = b'0' as usize;
    while b <= b'9' as usize {
        table[b] = (b - b'0' as usize) as u8;
        b += 1;
    }
    let mut lo: usize = b'a' as usize;
    while lo <= b'f' as usize {
        table[lo] = (lo - b'a' as usize + 10) as u8;
        lo += 1;
    }
    let mut hi: usize = b'A' as usize;
    while hi <= b'F' as usize {
        table[hi] = (hi - b'A' as usize + 10) as u8;
        hi += 1;
    }
    table
};

/// Two-digit ASCII decimal lookup table for branch-light `u64` formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// SplitMix64 Weyl increment constant.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// W3C `traceparent` version prefix (`"00-"`).
pub(crate) const W3C_VERSION_PREFIX: &[u8; 3] = b"00-";

/// AWS X-Ray root prefix (`"Root=1-"`).
pub(crate) const XRAY_ROOT_PREFIX: &[u8; 7] = b"Root=1-";

/// AWS X-Ray parent separator (`";Parent="`).
pub(crate) const XRAY_PARENT_SEP: &[u8; 8] = b";Parent=";

/// AWS X-Ray sampled separator (`";Sampled="`).
pub(crate) const XRAY_SAMPLED_SEP: &[u8; 9] = b";Sampled=";

/// AWS X-Ray field key `"root"`.
pub(crate) const XRAY_KEY_ROOT: &str = "root";

/// AWS X-Ray field key `"parent"`.
pub(crate) const XRAY_KEY_PARENT: &str = "parent";

/// AWS X-Ray field key `"sampled"`.
pub(crate) const XRAY_KEY_SAMPLED: &str = "sampled";

/// GCP Cloud Trace options sampled-in suffix (`";o=1"`).
pub(crate) const GCP_OPT_SAMPLED_IN: &[u8; 4] = b";o=1";

/// GCP Cloud Trace options sampled-out suffix (`";o=0"`).
pub(crate) const GCP_OPT_SAMPLED_OUT: &[u8; 4] = b";o=0";

/// Single-byte `"1"` string constant for sampled-in headers.
pub(crate) const STR_ONE: &str = "1";

/// Single-byte `"0"` string constant for sampled-out headers.
pub(crate) const STR_ZERO: &str = "0";

/// Lowercase `"true"` string constant for Zipkin B3 `X-B3-Sampled`.
pub(crate) const STR_TRUE: &str = "true";

/// Lowercase `"false"` string constant for Zipkin B3 `X-B3-Sampled`.
pub(crate) const STR_FALSE: &str = "false";

/// Root path literal `"/"`.
pub(crate) const ROOT_SLASH: &str = "/";

/// Excluded health-check path `"/healthz"` used by enterprise presets.
pub(crate) const PATH_HEALTHZ: &str = "/healthz";

/// Excluded readiness path `"/readyz"` used by enterprise presets.
pub(crate) const PATH_READYZ: &str = "/readyz";

/// Excluded metrics path `"/metrics"` used by enterprise presets.
pub(crate) const PATH_METRICS: &str = "/metrics";

/// Default `w3c` source label string.
pub(crate) const SRC_W3C: &str = "w3c";

/// Default `b3_single` source label string.
pub(crate) const SRC_B3_SINGLE: &str = "b3-single";

/// Default `b3_multi` source label string.
pub(crate) const SRC_B3_MULTI: &str = "b3-multi";

/// Default `aws_xray` source label string.
pub(crate) const SRC_AWS_XRAY: &str = "aws-xray";

/// Default `gcp` source label string.
pub(crate) const SRC_GCP: &str = "gcp";

/// Default `datadog` source label string.
pub(crate) const SRC_DATADOG: &str = "datadog";

/// Source label for locally generated root traces.
pub(crate) const SRC_GENERATED: &str = "generated";

/// Source label when no inbound context existed and root generation was disabled.
pub(crate) const SRC_NONE: &str = "none";

/// Error text when `sample_rate_bps > 10_000`.
pub(crate) const ERR_INVALID_SAMPLE_RATE: &str =
    "trace_context_bridge: sample_rate_bps must be in 0..=10000";

/// Error text when `precedence` is empty.
pub(crate) const ERR_EMPTY_PRECEDENCE: &str =
    "trace_context_bridge: precedence list must contain at least one TraceFormat";

/// Error text when an excluded path or prefix does not start with `/`.
pub(crate) const ERR_INVALID_PATH: &str =
    "trace_context_bridge: excluded path or prefix must start with '/': ";

/// Error text when `echo_trace_id_header` is empty or contains invalid header bytes.
pub(crate) const ERR_INVALID_HEADER_NAME: &str =
    "trace_context_bridge: header name must be non-empty ASCII token bytes: ";

/// Error text when `tracestate_vendor_entry` has invalid key or value syntax.
pub(crate) const ERR_INVALID_TRACESTATE_ENTRY: &str =
    "trace_context_bridge: invalid tracestate vendor key or value";

/// Error text when `max_tracestate_members` or `max_tracestate_bytes` is zero.
pub(crate) const ERR_INVALID_TRACESTATE_LIMITS: &str = "trace_context_bridge: max_tracestate_members and max_tracestate_bytes must be greater than zero";

/// Error text when `TraceContextBridgePlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "trace_context_bridge: plugin is already initialized";
