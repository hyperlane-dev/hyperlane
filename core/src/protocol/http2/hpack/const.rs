use super::*;

/// Default RFC 7541 HPACK dynamic header table capacity in bytes.
pub(crate) const HPACK_DEFAULT_TABLE_SIZE: usize = 4096;

/// Per-entry RFC 7541 §4.1 HPACK dynamic table accounting overhead in bytes.
pub(crate) const HPACK_ENTRY_OVERHEAD: usize = 32;

/// Maximum recycled string entries retained in [`HpackDynamicTable`]'s free pool.
pub(crate) const HPACK_FREE_POOL_CAP: usize = 64;

/// Maximum dynamic table entries allowed by RFC 7541 static index boundary (`1..=61`).
pub(crate) const HPACK_STATIC_LEN: usize = 61;

/// Pre-classified HPACK header tag for ordinary non-pseudo, non-special regular headers.
pub(super) const HPACK_TAG_PLAIN_REGULAR: u8 = 0;

/// Pre-classified HPACK header tag for pseudo-headers (other than `:authority`) and special regular headers.
pub(super) const HPACK_TAG_SPECIAL: u8 = 1;

/// Pre-classified HPACK header tag for `:authority` pseudo-headers.
pub(super) const HPACK_TAG_AUTHORITY: u8 = 2;

/// Pre-classified HPACK header tag for `:path` pseudo-headers.
pub(super) const HPACK_TAG_PATH: u8 = 3;

/// Compile-time classification tags parallel to [`HPACK_STATIC_TABLE`] (`index - 1`).
pub(super) const HPACK_STATIC_TAGS: [u8; HPACK_STATIC_LEN] = {
    let mut tags: [u8; HPACK_STATIC_LEN] = [HPACK_TAG_PLAIN_REGULAR; HPACK_STATIC_LEN];
    tags[0] = HPACK_TAG_AUTHORITY;
    let mut idx: usize = 1;
    while idx < 14 {
        tags[idx] = HPACK_TAG_SPECIAL;
        idx += 1;
    }
    tags[3] = HPACK_TAG_PATH;
    tags[4] = HPACK_TAG_PATH;
    tags[27] = HPACK_TAG_SPECIAL;
    tags[34] = HPACK_TAG_SPECIAL;
    tags[37] = HPACK_TAG_SPECIAL;
    tags[56] = HPACK_TAG_SPECIAL;
    tags
};

/// HPACK single-byte indexed representation for `:method GET` (static index 2).
pub(crate) const HPACK_IDX_METHOD_GET: u8 = 0x82;

/// HPACK single-byte indexed representation for `:method POST` (static index 3).
pub(crate) const HPACK_IDX_METHOD_POST: u8 = 0x83;

/// HPACK single-byte indexed representation for `:path /` (static index 4).
pub(crate) const HPACK_IDX_PATH_ROOT: u8 = 0x84;

/// HPACK single-byte indexed representation for `:scheme http` (static index 6).
pub(crate) const HPACK_IDX_SCHEME_HTTP: u8 = 0x86;

/// HPACK single-byte indexed representation for `:scheme https` (static index 7).
pub(crate) const HPACK_IDX_SCHEME_HTTPS: u8 = 0x87;

/// HPACK single-byte indexed representation for `:status 200` (static index 8).
pub(crate) const HPACK_IDX_STATUS_200: u8 = 0x88;

/// HPACK literal-without-indexing name prefix for `content-length` (static index 28 = `15 + 13`).
pub(crate) const HPACK_LIT_CONTENT_LENGTH_NAME: [u8; 2] = [0x0F, 0x0D];

/// Pre-encoded HPACK literal field `content-type: text/html; charset=utf-8` (static name index 31 = `15 + 16`).
pub(crate) const HPACK_FIELD_CT_HTML_UTF8: &[u8] = b"\x0f\x10\x18text/html; charset=utf-8";

/// Pre-encoded HPACK literal field `content-type: text/plain` (static name index 31 = `15 + 16`).
pub(crate) const HPACK_FIELD_CT_PLAIN: &[u8] = b"\x0f\x10\x0atext/plain";

/// Pre-encoded HPACK literal field `content-type: text/plain;charset=utf-8` (static name index 31 = `15 + 16`).
pub(crate) const HPACK_FIELD_CT_PLAIN_UTF8: &[u8] = b"\x0f\x10\x18text/plain;charset=utf-8";

/// Pre-encoded HPACK literal field `content-type: application/json` (static name index 31 = `15 + 16`).
pub(crate) const HPACK_FIELD_CT_JSON: &[u8] = b"\x0f\x10\x10application/json";

/// Pre-encoded HPACK block for `200 OK`, `content-length: 0`, `content-type: text/html; charset=utf-8`.
pub(crate) const H2_STATIC_200_ZERO_HTML: &[u8] =
    b"\x88\x0f\x0d\x010\x0f\x10\x18text/html; charset=utf-8";

/// Pre-encoded HPACK block for `200 OK`, `content-length: 0`, `content-type: text/plain`.
pub(crate) const H2_STATIC_200_ZERO_PLAIN: &[u8] = b"\x88\x0f\x0d\x010\x0f\x10\x0atext/plain";

/// Pre-encoded HPACK block for `200 OK`, `content-length: 0`, `content-type: text/plain;charset=utf-8`.
pub(crate) const H2_STATIC_200_ZERO_PLAIN_UTF8: &[u8] =
    b"\x88\x0f\x0d\x010\x0f\x10\x18text/plain;charset=utf-8";

/// Pre-encoded HPACK block for `200 OK`, `content-length: 0`, `content-type: application/json`.
pub(crate) const H2_STATIC_200_ZERO_JSON: &[u8] = b"\x88\x0f\x0d\x010\x0f\x10\x10application/json";

/// Pre-encoded HPACK fields `content-type: application/grpc` + `grpc-status: 0`.
pub(crate) const HPACK_FIELDS_GRPC_OK: &[u8] =
    b"\x0f\x10\x10application/grpc\x00\x0bgrpc-status\x010";

/// Pre-encoded HPACK header block for `100 Continue` (`:status 100`, static name index 8).
pub(crate) const HPACK_BLOCK_CONTINUE: &[u8] = b"\x08\x03100";

/// HPACK pseudo-header name `:method`.
pub(crate) const HPACK_PSEUDO_METHOD: &str = ":method";

/// HPACK pseudo-header name `:scheme`.
pub(crate) const HPACK_PSEUDO_SCHEME: &str = ":scheme";

/// HPACK pseudo-header name `:path`.
pub(crate) const HPACK_PSEUDO_PATH: &str = ":path";

/// HPACK pseudo-header name `:authority`.
pub(crate) const HPACK_PSEUDO_AUTHORITY: &str = ":authority";

/// HPACK header name bytes for `access-control-allow-origin` (static index 20).
pub(crate) const HPACK_NAME_ACAO: &[u8] = ACCESS_CONTROL_ALLOW_ORIGIN.as_bytes();

/// HPACK header name bytes for `age` (static index 21).
pub(crate) const HPACK_NAME_AGE: &[u8] = b"age";

/// HPACK header name bytes for `allow` (static index 22).
pub(crate) const HPACK_NAME_ALLOW: &[u8] = b"allow";

/// HPACK header name bytes for `cache-control` (static index 24).
pub(crate) const HPACK_NAME_CACHE_CONTROL: &[u8] = CACHE_CONTROL.as_bytes();

/// HPACK header name bytes for `content-disposition` (static index 25).
pub(crate) const HPACK_NAME_CONTENT_DISPOSITION: &[u8] = b"content-disposition";

/// HPACK header name bytes for `content-encoding` (static index 26).
pub(crate) const HPACK_NAME_CONTENT_ENCODING: &[u8] = CONTENT_ENCODING.as_bytes();

/// HPACK header name bytes for `content-language` (static index 27).
pub(crate) const HPACK_NAME_CONTENT_LANGUAGE: &[u8] = b"content-language";

/// HPACK header name bytes for `content-length` (static index 28).
pub(crate) const HPACK_NAME_CONTENT_LENGTH: &[u8] = CONTENT_LENGTH.as_bytes();

/// HPACK header name bytes for `content-location` (static index 29).
pub(crate) const HPACK_NAME_CONTENT_LOCATION: &[u8] = b"content-location";

/// HPACK header name bytes for `content-range` (static index 30).
pub(crate) const HPACK_NAME_CONTENT_RANGE: &[u8] = b"content-range";

/// HPACK header name bytes for `content-type` (static index 31).
pub(crate) const HPACK_NAME_CONTENT_TYPE: &[u8] = CONTENT_TYPE.as_bytes();

/// HPACK header name bytes for `date` (static index 33).
pub(crate) const HPACK_NAME_DATE: &[u8] = DATE.as_bytes();

/// HPACK header name bytes for `etag` (static index 34).
pub(crate) const HPACK_NAME_ETAG: &[u8] = ETAG.as_bytes();

/// HPACK header name bytes for `expires` (static index 36).
pub(crate) const HPACK_NAME_EXPIRES: &[u8] = b"expires";

/// HPACK header name bytes for `last-modified` (static index 44).
pub(crate) const HPACK_NAME_LAST_MODIFIED: &[u8] = b"last-modified";

/// HPACK header name bytes for `link` (static index 45).
pub(crate) const HPACK_NAME_LINK: &[u8] = b"link";

/// HPACK header name bytes for `location` (static index 46).
pub(crate) const HPACK_NAME_LOCATION: &[u8] = LOCATION.as_bytes();

/// HPACK header name bytes for `retry-after` (static index 53).
pub(crate) const HPACK_NAME_RETRY_AFTER: &[u8] = RETRY_AFTER.as_bytes();

/// HPACK header name bytes for `server` (static index 54).
pub(crate) const HPACK_NAME_SERVER: &[u8] = SERVER.as_bytes();

/// HPACK header name bytes for `set-cookie` (static index 55).
pub(crate) const HPACK_NAME_SET_COOKIE: &[u8] = SET_COOKIE.as_bytes();

/// HPACK header name bytes for `strict-transport-security` (static index 56).
pub(crate) const HPACK_NAME_HSTS: &[u8] = STATIC_HDR_HSTS.as_bytes();

/// HPACK header name bytes for `vary` (static index 59).
pub(crate) const HPACK_NAME_VARY: &[u8] = VARY.as_bytes();

/// HPACK header name bytes for `www-authenticate` (static index 61).
pub(crate) const HPACK_NAME_WWW_AUTHENTICATE: &[u8] = b"www-authenticate";

/// HPACK header name bytes for `accept-ranges` (static index 18).
pub(crate) const HPACK_NAME_ACCEPT_RANGES: &[u8] = ACCEPT_RANGES.as_bytes();

/// RFC 7541 Appendix A HPACK static table (61 entries, 1-indexed via `index - 1`).
pub(crate) const HPACK_STATIC_TABLE: [(&str, &str); HPACK_STATIC_LEN] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];
