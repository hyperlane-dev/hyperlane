/// Lowercase `cookie` request header lookup key.
pub const COOKIE_HEADER: &str = "cookie";

/// Canonical `Set-Cookie` response header name.
pub const SET_COOKIE_HEADER: &str = "set-cookie";

/// Lowercase `x-forwarded-proto` request header lookup key.
pub const X_FORWARDED_PROTO_HEADER: &str = "x-forwarded-proto";

/// Lowercase `forwarded` request header lookup key (RFC 7239).
pub const FORWARDED_HEADER: &str = "forwarded";

/// RFC 6265bis host-locked cookie prefix (`__Host-`).
pub const COOKIE_PREFIX_HOST: &str = "__Host-";

/// RFC 6265bis secure-only cookie prefix (`__Secure-`).
pub const COOKIE_PREFIX_SECURE: &str = "__Secure-";

/// [`Context`] attribute key storing per-request [`CookiePrefixState`](crate::CookiePrefixState).
pub const COOKIE_PREFIX_GUARD_ATTR: &str = "hyperlane_cookie_prefix_guard_state";

/// Canonical `Secure` attribute token.
pub const ATTR_SECURE: &str = "Secure";

/// Canonical `HttpOnly` attribute token.
pub const ATTR_HTTP_ONLY: &str = "HttpOnly";

/// Canonical `Path=/` attribute token.
pub const ATTR_PATH_ROOT: &str = "Path=/";

/// Canonical `SameSite=Lax` attribute token.
pub const ATTR_SAMESITE_LAX: &str = "SameSite=Lax";

/// Canonical `SameSite=Strict` attribute token.
pub const ATTR_SAMESITE_STRICT: &str = "SameSite=Strict";

/// Canonical `SameSite=None` attribute token.
pub const ATTR_SAMESITE_NONE: &str = "SameSite=None";

/// Preformatted `Context` attributes map key storing [`CookiePrefixState`](crate::CookiePrefixState).
pub(crate) const ATTR_MAP_KEY_STATE: &str = "External(\"hyperlane_cookie_prefix_guard_state\")";

/// Preformatted `Context` attributes map key staging a deferred HTTP/1.x `400` wire frame.
pub(crate) const ATTR_MAP_KEY_PENDING_400: &str =
    "External(\"hyperlane_cookie_prefix_guard_pending_400\")";

/// Lowercase `content-type` response header name used on rejected responses.
pub(crate) const HEADER_CONTENT_TYPE: &str = "content-type";

/// Lowercase `x-content-type-options` response header name used on rejected responses.
pub(crate) const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// Canonical `nosniff` directive value.
pub(crate) const VALUE_NOSNIFF: &str = "nosniff";

/// Canonical JSON `Content-Type` header value emitted on `400 Bad Request` rejections.
pub(crate) const REJECT_400_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// HTTP `400 Bad Request` status code.
pub(crate) const STATUS_BAD_REQUEST: usize = 400;

/// Frozen JSON body emitted when an insecure `__Host-` or `__Secure-` cookie is blocked.
pub(crate) const REJECT_400_INSECURE_BODY: &[u8] =
    br#"{"error":"insecure_cookie_prefix","status":400}"#;

/// Frozen HTTP/1.1 `400 Bad Request` wire frame for insecure cookie prefix rejections.
pub(crate) const WIRE_400_INSECURE_PREFIX: &[u8] = concat!(
    "HTTP/1.1 400 Bad Request\r\n",
    "content-type: application/json; charset=utf-8\r\n",
    "x-content-type-options: nosniff\r\n",
    "content-length: 47\r\n",
    "connection: keep-alive\r\n\r\n",
    r#"{"error":"insecure_cookie_prefix","status":400}"#,
)
.as_bytes();

/// Frozen JSON body emitted when a malformed or CTL-containing cookie header is blocked.
pub(crate) const REJECT_400_MALFORMED_BODY: &[u8] =
    br#"{"error":"malformed_cookie_header","status":400}"#;

/// Frozen HTTP/1.1 `400 Bad Request` wire frame for malformed cookie header rejections.
pub(crate) const WIRE_400_MALFORMED_COOKIE: &[u8] = concat!(
    "HTTP/1.1 400 Bad Request\r\n",
    "content-type: application/json; charset=utf-8\r\n",
    "x-content-type-options: nosniff\r\n",
    "content-length: 48\r\n",
    "connection: keep-alive\r\n\r\n",
    r#"{"error":"malformed_cookie_header","status":400}"#,
)
.as_bytes();

/// Lowercase HTTPS scheme token (`https`).
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Lowercase `proto=` parameter prefix inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PROTO_PREFIX: &str = "proto=";

/// Semicolon-space attribute separator (`"; "`).
pub(crate) const ATTR_SEP: &str = "; ";

/// Root path literal (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Maximum stack buffer capacity for normalizing a `Set-Cookie` header without heap allocation (`1024`).
pub(crate) const SET_COOKIE_STACK_CAP: usize = 1024;

/// Maximum stack buffer capacity for rebuilding a stripped inbound `Cookie` header (`512`).
pub(crate) const COOKIE_STRIP_STACK_CAP: usize = 512;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Packed 4-byte ASCII case-folding mask (`0x2020_2020`).
pub(crate) const CASE_FOLD_U32: u32 = 0x2020_2020;

/// Packed 8-byte ASCII case-folding mask (`0x2020_2020_2020_2020`).
pub(crate) const CASE_FOLD_U64: u64 = 0x2020_2020_2020_2020;

/// Packed little-endian lowercase `"path"` attribute key (`b"path"`).
pub(crate) const PACKED_PATH_U32: u32 = u32::from_le_bytes(*b"path");

/// Packed little-endian lowercase `"none"` value (`b"none"`).
pub(crate) const PACKED_NONE_U32: u32 = u32::from_le_bytes(*b"none");

/// Packed little-endian lowercase `"httponly"` attribute key (`b"httponly"`).
pub(crate) const PACKED_HTTPONLY_U64: u64 = u64::from_le_bytes(*b"httponly");

/// Packed little-endian lowercase `"samesite"` attribute key (`b"samesite"`).
pub(crate) const PACKED_SAMESITE_U64: u64 = u64::from_le_bytes(*b"samesite");

/// Packed little-endian lowercase `"secu"` head of `"secure"`.
pub(crate) const PACKED_SECU_U32: u32 = u32::from_le_bytes(*b"secu");

/// Packed little-endian lowercase `"re"` tail of `"secure"`.
pub(crate) const PACKED_RE_U16: u16 = u16::from_le_bytes(*b"re");

/// Packed little-endian lowercase `"doma"` head of `"domain"`.
pub(crate) const PACKED_DOMA_U32: u32 = u32::from_le_bytes(*b"doma");

/// Packed little-endian lowercase `"in"` tail of `"domain"`.
pub(crate) const PACKED_IN_U16: u16 = u16::from_le_bytes(*b"in");

/// Case-folding mask for 2-byte packed ASCII comparison.
pub(crate) const CASE_FOLD_U16: u16 = 0x2020;

/// Hardening flag bit: strip forbidden `Domain=` attribute.
pub(crate) const HARDEN_STRIP_DOMAIN: u8 = 1 << 0;

/// Hardening flag bit: fix `Path=/` attribute.
pub(crate) const HARDEN_FIX_PATH: u8 = 1 << 1;

/// Hardening flag bit: append `Secure` attribute.
pub(crate) const HARDEN_ADD_SECURE: u8 = 1 << 2;

/// Hardening flag bit: append `HttpOnly` attribute.
pub(crate) const HARDEN_ADD_HTTP_ONLY: u8 = 1 << 3;

/// Hardening flag bit: prefix violation occurred.
pub(crate) const HARDEN_PREFIX_VIOLATED: u8 = 1 << 4;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// ASCII semicolon byte `;`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte `=`.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII comma byte `,`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII double quote byte `"`.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = 0x09;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Lowest printable non-space ASCII byte (`0x21`).
pub(crate) const BYTE_VCHAR_MIN: u8 = 0x21;

/// 256-entry RFC 9110 `tchar` lookup table validating RFC 6265 cookie names (`1` = valid).
pub(crate) const COOKIE_NAME_LUT: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00..0x0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10..0x1F
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, // 0x20..0x2F: ! # $ % & ' * + - .
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 0x30..0x3F: 0-9
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x40..0x4F: A-O
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, // 0x50..0x5F: P-Z ^ _
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x60..0x6F: ` a-o
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, // 0x70..0x7F: p-z | ~
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x80..0x8F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x90..0x9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xA0..0xAF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xB0..0xBF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xC0..0xCF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xD0..0xDF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xE0..0xEF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xF0..0xFF
];

/// Error message prefix for invalid path rules.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid cookie-prefix-guard path rule: ";

/// Error message when `CookiePrefixGuardPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-cookie-prefix-guard is already initialized";

/// Debug struct label for [`CookiePrefixGuardEngine`](crate::CookiePrefixGuardEngine).
pub(crate) const DEBUG_ENGINE_NAME: &str = "CookiePrefixGuardEngine";

/// Debug field name for `inbound_prefix_action`.
pub(crate) const DEBUG_FIELD_INBOUND_PREFIX: &str = "inbound_prefix_action";

/// Debug field name for `malformed_cookie_action`.
pub(crate) const DEBUG_FIELD_MALFORMED: &str = "malformed_cookie_action";

/// Debug field name for `response_prefix_mode`.
pub(crate) const DEBUG_FIELD_RESPONSE_PREFIX: &str = "response_prefix_mode";

/// Debug field name for compiled path rules count.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";

/// SWAR broadcast constant of `0x01` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant for ASCII space (`0x20`) in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant for ASCII semicolon (`';'`) in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SEMICOLON: u64 = 0x3B3B_3B3B_3B3B_3B3B;

/// SWAR broadcast constant for ASCII equals (`'='`) in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_EQUALS: u64 = 0x3D3D_3D3D_3D3D_3D3D;

/// SWAR broadcast constant for ASCII `DEL` (`0x7F`) in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
