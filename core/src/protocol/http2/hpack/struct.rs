use super::*;

/// Per-connection RFC 7541 HPACK dynamic header table with zero-allocation entry recycling.
pub(crate) struct HpackDynamicTable {
    /// FIFO dynamic entries `(name, value, classification_tag)` with newest entry at index `0`.
    pub(super) entries: VecDeque<(String, String, u8)>,
    /// Recycled `(String, String)` pairs avoiding heap allocations on dynamic table churn.
    pub(super) free_pool: Vec<(String, String)>,
    /// Current dynamic table byte size per RFC 7541 §4.1.
    pub(super) size: usize,
    /// Current active dynamic table size limit (updated by HPACK size-update instructions).
    pub(super) max_size: usize,
    /// Maximum allowed dynamic table size advertised in `SETTINGS_HEADER_TABLE_SIZE`.
    pub(super) protocol_max_size: usize,
    /// Reusable scratch buffer for Huffman-decoded or copied header names.
    pub(super) name_scratch: Vec<u8>,
    /// Reusable scratch buffer for Huffman-decoded header values.
    pub(super) val_scratch: Vec<u8>,
}

/// Decoded HTTP/2 request framing metadata extracted from an HPACK `HEADERS` block.
#[derive(Debug)]
pub(crate) struct H2DecodedRequestMeta {
    /// Validated `content-length` value when declared by the client.
    pub(crate) declared_content_length: Option<usize>,
    /// Whether the client requested `100 Continue` and expects a non-empty body.
    pub(crate) expect_continue: bool,
    /// Whether the request method was `HEAD`.
    pub(crate) is_head: bool,
}

/// Framing metadata produced while encoding an HTTP/2 response `HEADERS` block.
#[derive(Clone, Copy, Debug)]
pub(crate) struct H2EncodedResponseMeta {
    /// Validated `content-length` value when announced by the response head.
    pub(crate) announced_len: Option<usize>,
    /// Whether body bytes must be suppressed (`HEAD`, `1xx`, `204`, `304`).
    pub(crate) suppress_body: bool,
}

/// Stack accumulator holding per-request HPACK field decode state during [`decode_hpack_request`].
pub(super) struct HpackFieldAcc<'a, 'b> {
    /// Destination framework request populated in place.
    pub(super) request: &'a mut Request,
    /// Destination target path string populated in place.
    pub(super) target: &'a mut String,
    /// Connection-local header entry pool.
    pub(super) local_pool: &'a mut Vec<(String, VecDeque<String>)>,
    /// Connection-local last validated `:authority` string.
    pub(super) cached_authority: &'b str,
    /// Maximum allowed total header list size.
    pub(super) max_header_list_size: usize,
    /// Maximum allowed regular header count.
    pub(super) max_header_count: usize,
    /// Maximum allowed header name length.
    pub(super) max_key_size: usize,
    /// Maximum allowed header value length.
    pub(super) max_val_size: usize,
    /// Maximum allowed request body size.
    pub(super) max_body_size: usize,
    /// Whether any non-default header count, key size, or value size limit is active.
    pub(super) has_header_limits: bool,
    /// Running RFC 7541 header list byte total.
    pub(super) total_list_size: usize,
    /// Parsed `:method` pseudo-header.
    pub(super) method: Option<Method>,
    /// Static `:scheme` pseudo-header (`http` or `https`).
    pub(super) scheme: Option<&'static str>,
    /// Owned non-standard `:scheme` pseudo-header.
    pub(super) scheme_owned: Option<String>,
    /// Whether `:path` has been observed.
    pub(super) has_path: bool,
    /// Whether `:path` equals `/`.
    pub(super) is_root_path: bool,
    /// Stack buffer for `:authority` bytes when differing from `cached_authority`.
    pub(super) authority_buf: StackBuf<u8, 128>,
    /// Whether `:authority` has been observed.
    pub(super) has_authority: bool,
    /// Whether `:authority` matched `cached_authority` directly.
    pub(super) authority_matches_cached: bool,
    /// Heap fallback for `:authority` longer than 128 bytes.
    pub(super) authority_owned: Option<String>,
    /// Stack buffer for `host` bytes when differing from `cached_authority`.
    pub(super) host_buf: StackBuf<u8, 128>,
    /// Whether `host` has been observed.
    pub(super) has_host: bool,
    /// Whether `host` matched `cached_authority` directly.
    pub(super) host_matches_cached: bool,
    /// Heap fallback for `host` longer than 128 bytes.
    pub(super) host_owned: Option<String>,
    /// Parsed `content-length` header value, if present.
    pub(super) declared_content_length: Option<usize>,
    /// Whether `expect: 100-continue` was observed.
    pub(super) expect_continue: bool,
    /// Whether any regular (non-pseudo) header has been observed.
    pub(super) seen_regular_header: bool,
    /// Count of regular headers observed so far.
    pub(super) header_count: usize,
    /// Whether previous request headers are being updated in place.
    pub(super) reuse_headers: bool,
    /// Bitmask of reused previous headers touched by this request.
    pub(super) touched_mask: u32,
    /// Inline staging slots for new headers when reusing previous header map.
    pub(super) new_stack: [Option<(String, VecDeque<String>)>; 4],
    /// Count of populated slots in `new_stack`.
    pub(super) new_len: usize,
    /// Overflow staging vector beyond four new headers.
    pub(super) new_overflow: Option<Vec<(String, VecDeque<String>)>>,
    /// Per-map bloom mask for fresh header insertions.
    pub(super) header_seen_mask: u64,
    /// First semantic HTTP/2 request error encountered while keeping dynamic table synchronized.
    pub(super) first_req_error: Option<RequestError>,
}
