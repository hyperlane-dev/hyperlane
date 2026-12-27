use super::*;

/// Single direct-mapped cached RFC 7541 Huffman decode entry on an HTTP/3 connection slot.
#[derive(Clone, Copy)]
pub(crate) struct H3HuffmanCacheEntry {
    /// Raw Huffman-encoded wire bytes (`0..raw_len`).
    pub(crate) raw: [u8; H3_HUFFMAN_CACHE_RAW_CAP],
    /// Validated UTF-8 decoded bytes (`0..dec_len`).
    pub(crate) dec: [u8; H3_HUFFMAN_CACHE_DEC_CAP],
    /// Length of the cached raw Huffman slice (`0` when slot is empty).
    pub(crate) raw_len: u8,
    /// Length of the cached decoded UTF-8 slice.
    pub(crate) dec_len: u8,
    /// Whether `dec[..dec_len]` was also validated as a lowercase HTTP/3 header name token.
    pub(crate) is_lower_name: bool,
}

/// Connection-local direct-mapped cache avoiding repeated Huffman decoding and header validation
/// when QPACK dynamic tables are disabled (`SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`).
pub(crate) struct H3HuffmanCache {
    /// Fixed direct-mapped entry table indexed by a fast wire-byte hash.
    pub(crate) entries: [H3HuffmanCacheEntry; H3_HUFFMAN_CACHE_SLOTS],
}

/// Metadata extracted while decoding an HTTP/3 request HEADERS frame in place.
#[derive(Clone, Copy, Debug)]
pub(crate) struct H3DecodedRequestMeta {
    /// Declared `content-length`, if present.
    pub(crate) declared_content_length: Option<usize>,
    /// Whether the request carries `Expect: 100-continue`.
    pub(crate) expect_continue: bool,
    /// Whether the request method is `HEAD`.
    pub(crate) is_head: bool,
}

/// Metadata extracted while encoding an HTTP/1.1 response head straight into an HTTP/3 HEADERS frame.
#[derive(Clone, Copy, Debug)]
pub(crate) struct H3EncodedResponseMeta {
    /// Validated `content-length` announced in the response head, if any.
    pub(crate) announced_len: Option<usize>,
    /// Whether body bytes must be suppressed (HEAD, 1xx, 204, 304).
    pub(crate) suppress_body: bool,
}

/// Binary trie node used once at startup to build the 8-bit Huffman lookup tables.
#[derive(Clone, Copy)]
pub(super) struct HuffmanTrieNode {
    /// Child node index for bit `0`, or `u16::MAX` when absent.
    pub(super) left: u16,
    /// Child node index for bit `1`, or `u16::MAX` when absent.
    pub(super) right: u16,
    /// Decoded byte symbol at a leaf, or `u16::MAX` for an internal node.
    pub(super) sym: u16,
}
