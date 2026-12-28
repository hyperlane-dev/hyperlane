/// Default combined health endpoint path.
pub const DEFAULT_HEALTH_PATH: &str = "/healthz";

/// Default liveness probe endpoint path.
pub const DEFAULT_LIVE_PATH: &str = "/livez";

/// Default readiness probe endpoint path.
pub const DEFAULT_READY_PATH: &str = "/readyz";

/// Default per-check execution timeout in milliseconds (2 seconds).
pub const DEFAULT_HEALTH_CHECK_TIMEOUT_MS: u64 = 2_000;

/// Default health report cache TTL in milliseconds (`0` disables caching).
pub const DEFAULT_HEALTH_CACHE_TTL_MS: u64 = 0;

/// `Cache-Control` directive preventing intermediaries from caching probe responses.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Detail text recorded when an individual health check exceeds its timeout.
pub(crate) const DETAIL_PROBE_TIMEOUT: &str = "probe timed out";

/// Detail text recorded when a probe task failed to join.
pub(crate) const DETAIL_PROBE_PANICKED: &str = "probe task panicked";

/// Pre-serialized JSON payload for a healthy non-draining empty-check probe response.
pub(crate) const JSON_HEALTH_UP: &[u8] = br#"{"status":"up","draining":false,"checks":[]}"#;

/// Pre-serialized JSON payload for a liveness response while draining.
pub(crate) const JSON_LIVE_DRAINING: &[u8] = br#"{"status":"up","draining":true,"checks":[]}"#;

/// Pre-serialized JSON payload for a readiness/health response while draining.
pub(crate) const JSON_READY_DRAINING: &[u8] = br#"{"status":"down","draining":true,"checks":[]}"#;

/// Pre-baked HTTP/1.1 `200 OK` JSON response prefix up to the `content-length` value.
pub(crate) const WIRE_HEALTH_200_PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncache-control: no-store\r\nconnection: keep-alive\r\ncontent-length: ";

/// Pre-baked HTTP/1.1 `503 Service Unavailable` JSON response prefix up to the `content-length` value.
pub(crate) const WIRE_HEALTH_503_PREFIX: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncache-control: no-store\r\nconnection: keep-alive\r\ncontent-length: ";

/// Pre-baked frozen HTTP/1.1 `200 OK` `HEAD` probe response wire frame.
pub(crate) const WIRE_HEALTH_200_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncache-control: no-store\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n";

/// Pre-baked frozen HTTP/1.1 `503 Service Unavailable` `HEAD` probe response wire frame.
pub(crate) const WIRE_HEALTH_503_HEAD: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncache-control: no-store\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n";

/// HTTP/1.1 header terminator (`\r\n\r\n`).
pub(crate) const WIRE_HEADER_END: &[u8] = b"\r\n\r\n";

/// JSON prefix for serialized [`HealthReport`] when overall status is `up` and not draining.
pub(crate) const JSON_REPORT_UP_FALSE: &[u8] = br#"{"status":"up","draining":false,"checks":["#;

/// JSON prefix for serialized [`HealthReport`] when overall status is `up` and draining.
pub(crate) const JSON_REPORT_UP_TRUE: &[u8] = br#"{"status":"up","draining":true,"checks":["#;

/// JSON prefix for serialized [`HealthReport`] when overall status is `degraded` and not draining.
pub(crate) const JSON_REPORT_DEGRADED_FALSE: &[u8] =
    br#"{"status":"degraded","draining":false,"checks":["#;

/// JSON prefix for serialized [`HealthReport`] when overall status is `degraded` and draining.
pub(crate) const JSON_REPORT_DEGRADED_TRUE: &[u8] =
    br#"{"status":"degraded","draining":true,"checks":["#;

/// JSON prefix for serialized [`HealthReport`] when overall status is `down` and not draining.
pub(crate) const JSON_REPORT_DOWN_FALSE: &[u8] = br#"{"status":"down","draining":false,"checks":["#;

/// JSON prefix for serialized [`HealthReport`] when overall status is `down` and draining.
pub(crate) const JSON_REPORT_DOWN_TRUE: &[u8] = br#"{"status":"down","draining":true,"checks":["#;

/// JSON field prefix for `name` inside a serialized [`CheckReport`].
pub(crate) const JSON_CHECK_NAME: &[u8] = br#"{"name":"#;

/// JSON field prefix for `status` `"up"` inside a serialized [`CheckReport`].
pub(crate) const JSON_CHECK_STATUS_UP: &[u8] = br#","status":"up""#;

/// JSON field prefix for `status` `"degraded"` inside a serialized [`CheckReport`].
pub(crate) const JSON_CHECK_STATUS_DEGRADED: &[u8] = br#","status":"degraded""#;

/// JSON field prefix for `status` `"down"` inside a serialized [`CheckReport`].
pub(crate) const JSON_CHECK_STATUS_DOWN: &[u8] = br#","status":"down""#;

/// JSON field prefix for optional `detail` inside a serialized [`CheckReport`].
pub(crate) const JSON_CHECK_DETAIL: &[u8] = br#","detail":"#;

/// JSON field prefix for `latency_ms` inside a serialized [`CheckReport`].
pub(crate) const JSON_CHECK_LATENCY: &[u8] = br#","latency_ms":"#;

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Lowercase hexadecimal digits for `\u00XX` JSON control escapes.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// JSON Unicode escape prefix for ASCII control bytes.
pub(crate) const JSON_UNICODE_PREFIX: &[u8] = b"\\u00";

/// SWAR high-bit lane mask (`0x80` per byte) for 8-byte parallel JSON escape scanning.
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `0x01` per byte for exact-byte equality detection.
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x20` per byte for `< 0x20` control-byte detection.
pub(crate) const SWAR_SPACE: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `"` (`0x22`) per byte for JSON quote detection.
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast of `\` (`0x5C`) per byte for JSON backslash detection.
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;
