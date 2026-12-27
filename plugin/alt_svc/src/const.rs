/// Canonical RFC 7838 `Alt-Svc` response header name.
pub const ALT_SVC_HEADER_NAME: &str = "Alt-Svc";

/// Canonical lowercase `alt-used` request header lookup key.
pub const ALT_USED_REQUEST_HEADER_NAME: &str = "alt-used";

/// [`Context`] attribute key storing per-request Alternative Services state and overrides.
pub const ALT_SVC_ATTR: &str = "hyperlane_alt_svc_context";

/// RFC 7838 `clear` directive value invalidating cached alternative services for the origin.
pub const ALT_SVC_CLEAR_VALUE: &str = "clear";

/// Default HTTP/3 ALPN protocol identifier (`h3`).
pub const PROTOCOL_H3: &str = "h3";

/// Default HTTPS/HTTP/3 port (`443`).
pub const DEFAULT_H3_PORT: u16 = 443;

/// Default RFC 7838 alternative service max-age in seconds (24 hours = `86400`).
pub const DEFAULT_ALT_SVC_MAX_AGE: u64 = 86_400;

/// Persistent HTTP/3 preset max-age in seconds (30 days = `2592000`).
pub const PERSISTENT_ALT_SVC_MAX_AGE: u64 = 2_592_000;

/// Default HTTP rejection status code (`421 Misdirected Request`) when the `Alt-Used` guard blocks a request.
pub const DEFAULT_REJECT_STATUS: usize = 421;

/// Default `Content-Type` header emitted on `Alt-Used` guard rejections.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default plain-text response body emitted on `Alt-Used` guard rejections.
pub const DEFAULT_REJECT_BODY: &str = "Misdirected Request: disallowed Alt-Used authority";

/// Preformatted `Context` attribute map key for [`ALT_SVC_ATTR`].
pub(crate) const ALT_SVC_ATTR_MAP_KEY: &str = "External(\"hyperlane_alt_svc_context\")";

/// Preformatted `Context` attribute map key for staged `Alt-Used` rejection slot.
pub(crate) const ALT_USED_REJECT_MAP_KEY: &str = "External(\"hyperlane_alt_svc_reject_marker\")";

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Linear small-table threshold above which exact path rules switch to `HashMapXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Linear small-set threshold above which allowed `Alt-Used` hosts switch to `HashSetXxHash3_64`.
pub(crate) const ALLOWED_HOST_LINEAR_THRESHOLD: usize = 8;

/// Lowercase `x-forwarded-proto` request header lookup key used by `only_on_tls`.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercase `forwarded` request header lookup key used by `only_on_tls`.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Lowercase `https` scheme token matched in proxy forwarding headers.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Lowercase `proto=https` directive matched inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PROTO_HTTPS: &str = "proto=https";

/// Default authority for HTTP/3 standard presets (`":443"`).
pub(crate) const DEFAULT_H3_AUTHORITY: &str = ":443";

/// Parameter prefix for RFC 7838 max-age (`"; ma="`).
pub(crate) const PARAM_MAX_AGE_PREFIX: &str = "; ma=";

/// Parameter suffix for RFC 7838 persistence (`"; persist=1"`).
pub(crate) const PARAM_PERSIST: &str = "; persist=1";

/// Comma-space delimiter separating multiple RFC 7838 alternative service entries.
pub(crate) const ENTRY_SEP: &str = ", ";

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Frozen HTTP/1.1 rejection response status line prefix.
pub(crate) const H11_STATUS_PREFIX: &str = "HTTP/1.1 ";

/// Frozen HTTP/1.1 `Content-Type` header prefix.
pub(crate) const H11_CONTENT_TYPE_PREFIX: &str = "\r\nContent-Type: ";

/// Frozen HTTP/1.1 `Content-Length` header prefix.
pub(crate) const H11_CONTENT_LENGTH_PREFIX: &str = "\r\nContent-Length: ";

/// Frozen HTTP/1.1 header block terminator.
pub(crate) const H11_HEAD_END: &str = "\r\n\r\n";

/// Minimum HTTP success/redirect status code (`200`) matched when `only_on_success` is enabled.
pub(crate) const SUCCESS_STATUS_MIN: usize = 200;

/// Maximum HTTP success/redirect status code (`399`) matched when `only_on_success` is enabled.
pub(crate) const SUCCESS_STATUS_MAX: usize = 399;

/// Minimum allowed custom rejection status code (`400`).
pub(crate) const MIN_REJECT_STATUS: usize = 400;

/// Maximum allowed custom rejection status code (`599`).
pub(crate) const MAX_REJECT_STATUS: usize = 599;

/// Maximum `Alt-Used` authority byte length normalized on the stack before falling back to heap allocation.
pub(crate) const AUTHORITY_STACK_CAP: usize = 256;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Lowest printable non-space ASCII byte (`0x21`, `'!'`).
pub(crate) const ASCII_VCHAR_MIN: u8 = 0x21;

/// Highest printable ASCII byte (`0x7E`, `'~'`).
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// Disallowed authority delimiter `/` (`0x2F`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Disallowed authority delimiter `?` (`0x3F`).
pub(crate) const BYTE_QUERY: u8 = b'?';

/// Disallowed authority delimiter `#` (`0x23`).
pub(crate) const BYTE_HASH: u8 = b'#';

/// Disallowed authority delimiter `@` (`0x40`).
pub(crate) const BYTE_AT: u8 = b'@';

/// Disallowed authority delimiter `\` (`0x5C`).
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// Disallowed authority delimiter `"` (`0x22`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// Error message when a `Services` directive contains no entries.
pub(crate) const ERR_EMPTY_SERVICES: &str = "alt-svc services list must not be empty";

/// Error message prefix for invalid ALPN protocol identifiers.
pub(crate) const ERR_INVALID_PROTOCOL: &str = "invalid alt-svc protocol id: ";

/// Error message prefix for invalid alternative service authority values.
pub(crate) const ERR_INVALID_AUTHORITY: &str = "invalid alt-svc authority: ";

/// Error message prefix for invalid path rule patterns.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid alt-svc path rule: ";

/// Error message prefix for invalid `Alt-Used` allowlist entries.
pub(crate) const ERR_INVALID_ALLOWED_HOST: &str = "invalid alt-used allowed host: ";

/// Error message prefix for invalid rejection status codes.
pub(crate) const ERR_INVALID_STATUS: &str = "invalid alt-svc reject status: ";

/// Error message prefix for invalid rejection header values.
pub(crate) const ERR_INVALID_HEADER_VAL: &str = "invalid alt-svc header value: ";

/// Error message when `AltSvcPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "hyperlane-plugin-alt-svc is already initialized";

/// Debug struct name for `AltSvcEngine`.
pub(crate) const DEBUG_ENGINE_NAME: &str = "AltSvcEngine";

/// Debug field name for compiled default header value.
pub(crate) const DEBUG_FIELD_HEADER: &str = "default_header";

/// Debug field name for `Alt-Used` guard mode.
pub(crate) const DEBUG_FIELD_GUARD_MODE: &str = "alt_used_guard_mode";

/// Debug field name for compiled path rules count.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";

/// Debug field name for allowed `Alt-Used` hosts count.
pub(crate) const DEBUG_FIELD_ALLOWED_HOSTS: &str = "allowed_alt_used_hosts";

/// SWAR broadcast constant of `0x01` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant for `/` (`0x2F`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SLASH: u64 = 0x2F2F_2F2F_2F2F_2F2F;

/// SWAR broadcast constant for `?` (`0x3F`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_QUERY: u64 = 0x3F3F_3F3F_3F3F_3F3F;

/// SWAR broadcast constant for `#` (`0x23`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HASH: u64 = 0x2323_2323_2323_2323;

/// SWAR broadcast constant for `@` (`0x40`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_AT: u64 = 0x4040_4040_4040_4040;

/// SWAR broadcast constant for `\` (`0x5C`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast constant for `"` (`0x22`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_QUOTE: u64 = 0x2222_2222_2222_2222;

/// SWAR broadcast constant for `0x7F` (`DEL`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
