use super::*;

/// Per-connection RFC 7541 HPACK dynamic header table with zero-allocation entry recycling.
pub(crate) struct HpackDynamicTable {
    /// FIFO dynamic entries with newest entry at index `0`.
    pub(super) entries: VecDeque<(String, String)>,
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
