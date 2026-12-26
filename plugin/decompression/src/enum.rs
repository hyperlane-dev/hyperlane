/// Operating mode governing how [`DecompressionEngine`](crate::DecompressionEngine) handles compressed requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DecompressionMode {
    /// Decompresses valid payloads in place and rejects zip bombs, corrupt streams, or unsupported encodings.
    #[default]
    Enforce,
    /// Evaluates limits and records telemetry and [`DecompressionDecisionRecord`](crate::DecompressionDecisionRecord) without rejecting or mutating requests.
    Monitor,
}

/// Supported HTTP `Content-Encoding` algorithms decoded by [`DecompressionEngine`](crate::DecompressionEngine).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecompressionEncoding {
    /// RFC 1952 `gzip` (and `x-gzip` alias).
    Gzip,
    /// RFC 1950/1951 `deflate` (zlib-wrapped with raw deflate fallback).
    Deflate,
    /// RFC 7932 `br` (Brotli).
    Brotli,
    /// RFC 8878 `zstd` (Zstandard).
    Zstd,
}

/// Reason a compressed request was rejected by [`DecompressionEngine`](crate::DecompressionEngine).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecompressionRejectReason {
    /// Decompressed output exceeded `max_decompressed_bytes`, `max_expansion_ratio`, or `max_chain_depth` (`413 Payload Too Large`).
    ZipBomb,
    /// `Content-Encoding` named an unknown or disabled coding (`415 Unsupported Media Type`).
    UnsupportedEncoding,
    /// Compressed payload or `Content-Encoding` header was malformed or truncated (`400 Bad Request`).
    CorruptPayload,
}

/// Outcome produced by [`DecompressionEngine`](crate::DecompressionEngine) for a single request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecompressionDecision {
    /// Request body was successfully decompressed in place.
    Decompressed,
    /// Request triggered rejection in [`DecompressionMode::Enforce`] mode.
    Rejected(DecompressionRejectReason),
    /// Request was evaluated in [`DecompressionMode::Monitor`] mode without mutating or rejecting it.
    Monitored(Option<DecompressionRejectReason>),
    /// Request bypassed immediately because the kill-switch was disabled.
    BypassedKillSwitch,
    /// Request skipped because it had no body, no `Content-Encoding`, `identity`, or fell outside route/method scope.
    Skipped,
}

/// Configuration and initialization errors returned by [`DecompressionEngine::compile`](crate::DecompressionEngine::compile) and [`DecompressionPlugin::init`](crate::DecompressionPlugin::init).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecompressionError {
    /// A configured route path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// A configured header name was empty or contained invalid RFC 9110 `tchar` bytes.
    InvalidHeaderName(String),
    /// A configured header value contained forbidden control bytes.
    InvalidHeaderValue(String),
    /// Configured `max_decompressed_bytes` was zero.
    InvalidMaxBytes,
    /// Configured `max_chain_depth` was zero or exceeded [`MAX_ALLOWED_CHAIN_DEPTH`](crate::MAX_ALLOWED_CHAIN_DEPTH).
    InvalidChainDepth,
    /// [`DecompressionPlugin::init`](crate::DecompressionPlugin::init) was called more than once.
    AlreadyInitialized,
}
