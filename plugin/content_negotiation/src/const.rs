/// Default request middleware hook priority for [`ContentNegotiationRequestHook`].
pub const CONTENT_NEGOTIATION_REQUEST_ORDER: isize = -73;

/// Default response middleware hook priority for [`ContentNegotiationResponseHook`].
pub const CONTENT_NEGOTIATION_RESPONSE_ORDER: isize = -57;

/// Maximum fixed-point quality factor (`1.000`).
pub const MAX_QUALITY_VALUE: u16 = 1000;

/// Minimum unacceptable fixed-point quality factor (`0.000`).
pub const ZERO_QUALITY_VALUE: u16 = 0;

/// Default maximum comma-separated tokens parsed per negotiation header.
pub const DEFAULT_MAX_HEADER_TOKENS: usize = 32;

/// Default maximum byte length parsed per negotiation header before rejecting as invalid.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 2048;

/// Maximum offered variants permitted per dimension inside one [`NegotiationProfile`].
pub const MAX_OFFERS_PER_DIMENSION: usize = 32;

/// `Vary` bitmask flag for the `Accept` header.
pub const VARY_BIT_ACCEPT: u8 = 0b0001;

/// `Vary` bitmask flag for the `Accept-Language` header.
pub const VARY_BIT_ACCEPT_LANGUAGE: u8 = 0b0010;

/// `Vary` bitmask flag for the `Accept-Encoding` header.
pub const VARY_BIT_ACCEPT_ENCODING: u8 = 0b0100;

/// `Vary` bitmask flag for the `Accept-Charset` header.
pub const VARY_BIT_ACCEPT_CHARSET: u8 = 0b1000;

/// Method scope bit for HTTP `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// Method scope bit for HTTP `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method scope bit for HTTP `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// Method scope bit for HTTP `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method scope bit for HTTP `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method scope bit for HTTP `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method scope bit for HTTP `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method scope bit for any other HTTP method.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = METHOD_BIT_GET
    | METHOD_BIT_HEAD
    | METHOD_BIT_POST
    | METHOD_BIT_PUT
    | METHOD_BIT_PATCH
    | METHOD_BIT_DELETE
    | METHOD_BIT_OPTIONS
    | METHOD_BIT_OTHER;

/// `Context` attribute key storing the negotiated [`NegotiationResult`] for downstream handlers.
pub const NEGOTIATION_ATTR_KEY: &str = "hyperlane_content_negotiation_result";

/// Default RFC 9457 JSON body returned with HTTP `406 Not Acceptable`.
pub const DEFAULT_REJECT_BODY: &str =
    "{\"type\":\"about:blank\",\"title\":\"Not Acceptable\",\"status\":406}";

/// Default `Content-Type` header returned with HTTP `406 Not Acceptable`.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/problem+json; charset=utf-8";

/// Preformatted external context attribute map key matching [`NEGOTIATION_ATTR_KEY`].
pub(crate) const NEGOTIATION_ATTR_MAP_KEY: &str =
    "External(\"hyperlane_content_negotiation_result\")";

/// Maximum trie node child count using a flat linear array before switching to `HashMapXxHash3_64`.
pub(crate) const PREFIX_SMALL_CHILDREN_MAX: usize = 8;

/// Maximum exact route count scanned linearly before switching to `HashMapXxHash3_64`.
pub(crate) const EXACT_SMALL_MAX: usize = 8;

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum pre-allocated `(media_idx, encoding_idx)` result matrix entries per dual-dimension profile.
pub(crate) const DUAL_CACHE_MAX_ENTRIES: usize = 16;

/// Preformatted external context attribute map key passing frozen HTTP/1.1 `406` wire bytes from `try_handle_sync` to `new`.
pub(crate) const PENDING_406_ATTR_MAP_KEY: &str =
    "External(\"hyperlane_content_negotiation_pending_406\")";

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Canonical `identity` encoding token per RFC 9110 §12.5.3.
pub(crate) const ENCODING_IDENTITY: &str = "identity";

/// Canonical `Vary` token for `Accept`.
pub(crate) const VARY_NAME_ACCEPT: &str = "Accept";

/// Canonical `Vary` token for `Accept-Language`.
pub(crate) const VARY_NAME_ACCEPT_LANGUAGE: &str = "Accept-Language";

/// Canonical `Vary` token for `Accept-Encoding`.
pub(crate) const VARY_NAME_ACCEPT_ENCODING: &str = "Accept-Encoding";

/// Canonical `Vary` token for `Accept-Charset`.
pub(crate) const VARY_NAME_ACCEPT_CHARSET: &str = "Accept-Charset";

/// Wildcard token used across negotiation headers.
pub(crate) const WILDCARD_TOKEN: &str = "*";

/// Wildcard media range token (`*/*`).
pub(crate) const WILDCARD_MEDIA_TYPE: &str = "*/*";

/// HTTP/1.1 `406 Not Acceptable` status line prefix.
pub(crate) const HTTP11_406_STATUS_LINE: &str = "HTTP/1.1 406 Not Acceptable\r\n";

/// HTTP/1.1 `Content-Type:` header prefix.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// HTTP/1.1 `Content-Length:` header prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// HTTP/1.1 `Vary:` header prefix.
pub(crate) const WIRE_VARY_PREFIX: &str = "vary: ";

/// HTTP/1.1 `Connection: keep-alive` header line.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Comma-space separator for multi-token `Vary` header assembly.
pub(crate) const VARY_SEP: &str = ", ";

/// Root route path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Error text when a profile configures no offered variants across any dimension.
pub(crate) const ERR_EMPTY_PROFILE: &str =
    "content negotiation profile must configure at least one offered variant";

/// Error text prefix when a route path is invalid.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid content negotiation route path: ";

/// Error text prefix when two profiles register the same route path.
pub(crate) const ERR_DUPLICATE_PATH_PREFIX: &str = "duplicate content negotiation route path: ";

/// Error text prefix when an offered variant fails validation.
pub(crate) const ERR_INVALID_OFFER_PREFIX: &str = "invalid content negotiation offer for ";

/// Error text prefix when a dimension exceeds [`MAX_OFFERS_PER_DIMENSION`].
pub(crate) const ERR_TOO_MANY_OFFERS_PREFIX: &str =
    "content negotiation offer count exceeds maximum: ";

/// Error text when [`ContentNegotiationPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "content negotiation plugin is already initialized";

/// Display label for [`NegotiationDimension::MediaType`].
pub(crate) const DIM_LABEL_MEDIA_TYPE: &str = "media-type";

/// Display label for [`NegotiationDimension::Language`].
pub(crate) const DIM_LABEL_LANGUAGE: &str = "language";

/// Display label for [`NegotiationDimension::Encoding`].
pub(crate) const DIM_LABEL_ENCODING: &str = "encoding";

/// Display label for [`NegotiationDimension::Charset`].
pub(crate) const DIM_LABEL_CHARSET: &str = "charset";

/// ASCII byte `'0'`.
pub(crate) const BYTE_ASCII_ZERO: u8 = b'0';

/// ASCII byte `'1'`.
pub(crate) const BYTE_ASCII_ONE: u8 = b'1';

/// ASCII byte `'.'`.
pub(crate) const BYTE_ASCII_DOT: u8 = b'.';

/// ASCII byte `'='`.
pub(crate) const BYTE_ASCII_EQ: u8 = b'=';

/// ASCII byte `'q'`.
pub(crate) const BYTE_ASCII_Q_LOWER: u8 = b'q';

/// ASCII byte `'Q'`.
pub(crate) const BYTE_ASCII_Q_UPPER: u8 = b'Q';

/// ASCII byte `'-'`.
pub(crate) const BYTE_ASCII_DASH: u8 = b'-';

/// Lookup table marking valid RFC 9110 HTTP token (`tchar`) bytes.
pub(crate) const HTTP_TOKEN_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        table[b] = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        b += 1;
    }
    table
};

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
