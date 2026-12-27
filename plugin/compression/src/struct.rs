use super::*;

/// Configuration for [`CompressionPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CompressionConfig {
    /// Whether inbound compressed requests (`gzip`, `deflate`, `br`) are automatically decompressed.
    #[get(type(copy))]
    pub(crate) decompress_requests: bool,
    /// Whether unknown inbound `Content-Encoding` headers return `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) reject_unknown_encoding: bool,
    /// Upper bound in bytes on decompressed inbound request payloads (`413` when exceeded).
    #[get(type(copy))]
    pub(crate) max_decompressed_bytes: usize,
    /// Whether outgoing responses are automatically negotiated via `Accept-Encoding`.
    #[get(type(copy))]
    pub(crate) compress_responses: bool,
    /// Minimum outgoing body length eligible for compression.
    #[get(type(copy))]
    pub(crate) min_body_bytes: usize,
    /// Enable Brotli (`br`) response compression.
    #[get(type(copy))]
    pub(crate) enable_brotli: bool,
    /// Enable Gzip (`gzip`) response compression.
    #[get(type(copy))]
    pub(crate) enable_gzip: bool,
    /// Enable Deflate (`deflate`) response compression.
    #[get(type(copy))]
    pub(crate) enable_deflate: bool,
    /// MIME type prefixes skipped for response compression.
    pub(crate) skip_mime_prefixes: Vec<String>,
}

/// Precompiled compression engine backing [`CompressionRequestHook`] and [`CompressionResponseHook`].
#[derive(Clone, Debug)]
pub struct CompressionPlugin {
    /// Cached flag controlling inbound request decompression.
    pub(crate) decompress_requests: bool,
    /// Cached flag controlling unknown inbound encoding rejection.
    pub(crate) reject_unknown_encoding: bool,
    /// Cached upper bound on decompressed inbound request payload bytes.
    pub(crate) max_decompressed_bytes: usize,
    /// Cached flag controlling outgoing response negotiation.
    pub(crate) compress_responses: bool,
    /// Cached minimum outgoing response body size eligible for compression.
    pub(crate) min_body_bytes: usize,
    /// Cached Brotli enablement flag.
    pub(crate) enable_brotli: bool,
    /// Cached Gzip enablement flag.
    pub(crate) enable_gzip: bool,
    /// Cached Deflate enablement flag.
    pub(crate) enable_deflate: bool,
    /// Cached flag set when at least one response codec is enabled.
    pub(crate) any_codec_enabled: bool,
    /// Lowercased excluded MIME prefixes.
    pub(crate) skip_mime_lower: Box<[String]>,
    /// 256-bit first-byte filter mask over `skip_mime_lower` (both lower and upper ASCII forms).
    pub(crate) skip_mime_first_mask: [u64; 4],
    /// Prebuilt `415 Unsupported Media Type` wire response.
    pub(crate) unsupported_wire: Vec<u8>,
    /// Prebuilt `413 Payload Too Large` wire response.
    pub(crate) limit_wire: Vec<u8>,
}

/// Keep-alive reusable attribute slot staging a synchronous `413`/`415` rejection across `try_handle_sync -> handle`.
pub(crate) struct CompressionRejectSlot {
    /// Whether a synchronous rejection is pending async wire flush.
    pub(crate) pending: bool,
    /// Staged rejection status (`413` or `415`).
    pub(crate) status: HttpStatus,
}

/// Opt-in request middleware performing bounded decompression of compressed request bodies.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-104)]
pub struct CompressionRequestHook;

/// Opt-in response middleware negotiating `Content-Encoding` and merging `Vary: Accept-Encoding`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-55)]
pub struct CompressionResponseHook;
