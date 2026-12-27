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
    /// Lowercased excluded MIME prefixes sorted by first byte for O(1) bucketed lookup.
    pub(crate) skip_mime_lower: Box<[String]>,
    /// 256-bit first-byte filter mask over `skip_mime_lower` (both lower and upper ASCII forms).
    pub(crate) skip_mime_first_mask: [u64; 4],
    /// Per-first-byte `(start, end)` bucket slices into `skip_mime_lower`.
    pub(crate) skip_mime_buckets: Box<[(u16, u16); 256]>,
    /// 256-bit prefilter mask over byte 12 of `application/*` excluded MIME prefixes.
    pub(crate) skip_mime_app_byte12_mask: [u64; 4],
    /// Whether any excluded prefix starts with `"application/"` and has length `<= 12` (or starts with `'a'` without `"application/"`).
    pub(crate) skip_mime_app_has_short: bool,
    /// Minimum byte length across all configured excluded MIME prefixes.
    pub(crate) skip_mime_min_len: usize,
    /// Prebuilt `415 Unsupported Media Type` wire response.
    pub(crate) unsupported_wire: Vec<u8>,
    /// Prebuilt `413 Payload Too Large` wire response.
    pub(crate) limit_wire: Vec<u8>,
}

/// Precompiled bucketed MIME exclusion filter index built once in [`CompressionPlugin::new`].
pub(crate) struct MimeFilterIndex {
    /// Excluded lowercase prefixes sorted by first byte.
    pub(crate) prefixes: Box<[String]>,
    /// 256-bit first-byte prefilter mask (both lower and upper ASCII forms).
    pub(crate) first_mask: [u64; 4],
    /// Per-first-byte `(start, end)` bucket ranges into `prefixes`.
    pub(crate) buckets: Box<[(u16, u16); 256]>,
    /// 256-bit prefilter mask over byte 12 for `application/*` excluded prefixes.
    pub(crate) app_byte12_mask: [u64; 4],
    /// `true` when an `'a'`-prefixed rule could match `application/*` without matching byte 12.
    pub(crate) app_has_short: bool,
    /// Minimum prefix byte length across `prefixes`.
    pub(crate) min_len: usize,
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
