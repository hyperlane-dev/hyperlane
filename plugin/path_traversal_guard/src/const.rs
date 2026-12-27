/// Diagnostic HTTP response header name emitted when `emit_guard_header` is enabled (lowercase).
pub const HEADER_X_PATH_GUARD: &str = "x-path-guard";

/// Context attribute key storing the matched [`PathTraversalDecision`](crate::PathTraversalDecision).
pub const ATTR_PATH_TRAVERSAL_GUARD_DECISION: &str = "hyperlane.path_traversal_guard.decision";

/// Diagnostic `X-Path-Guard` value emitted for clean allowed requests (`allow`).
pub const VALUE_PATH_GUARD_ALLOW: &str = "allow";

/// Diagnostic `X-Path-Guard` value emitted for audited threats under `monitor_only` (`monitor`).
pub const VALUE_PATH_GUARD_MONITOR: &str = "monitor";

/// Diagnostic `X-Path-Guard` value emitted on blocked traversal responses (`block`).
pub const VALUE_PATH_GUARD_BLOCK: &str = "block";

/// Diagnostic `X-Path-Guard` value emitted when a request bypassed inspection (`bypass`).
pub const VALUE_PATH_GUARD_BYPASS: &str = "bypass";

/// Default maximum permitted path segment depth (`32`).
pub const DEFAULT_MAX_SEGMENT_DEPTH: usize = 32;

/// Upper bound accepted for configured `max_segment_depth` (`256`).
pub const MAX_CONFIGURABLE_SEGMENT_DEPTH: usize = 256;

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

/// Method bitmask covering all standard and custom HTTP methods.
pub const METHOD_MASK_ALL: u16 = METHOD_BIT_GET
    + METHOD_BIT_HEAD
    + METHOD_BIT_POST
    + METHOD_BIT_PUT
    + METHOD_BIT_PATCH
    + METHOD_BIT_DELETE
    + METHOD_BIT_OPTIONS
    + METHOD_BIT_OTHER;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping a monotonic thread counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Preformatted `Context` attributes map key for [`ATTR_PATH_TRAVERSAL_GUARD_DECISION`].
pub(crate) const ATTR_MAP_KEY_DECISION: &str =
    "External(\"hyperlane.path_traversal_guard.decision\")";

/// Preformatted `Context` attributes map key staging a deferred HTTP/1.1 `400`/`403` wire frame.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str =
    "External(\"hyperlane.path_traversal_guard.pending_wire\")";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Frozen `Content-Type` header emitted on `400`/`403` rejections.
pub(crate) const REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Frozen JSON body emitted on `400 Bad Request` rejections (47 bytes).
pub(crate) const REJECT_400_BODY: &[u8] = br#"{"error":"path_traversal_blocked","status":400}"#;

/// Frozen JSON body emitted on `403 Forbidden` rejections (47 bytes).
pub(crate) const REJECT_403_BODY: &[u8] = br#"{"error":"path_traversal_blocked","status":403}"#;

/// Frozen HTTP/1.1 `400 Bad Request` header block without `X-Path-Guard` matching [`REJECT_400_BODY`].
pub(crate) const WIRE_400_HEAD_PLAIN: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 47\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `400 Bad Request` header block with `x-path-guard: block`.
pub(crate) const WIRE_400_HEAD_GUARD: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\nx-path-guard: block\r\ncontent-length: 47\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` header block without `X-Path-Guard` matching [`REJECT_403_BODY`].
pub(crate) const WIRE_403_HEAD_PLAIN: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 47\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` header block with `x-path-guard: block`.
pub(crate) const WIRE_403_HEAD_GUARD: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncontent-type: application/json; charset=utf-8\r\nx-path-guard: block\r\ncontent-length: 47\r\nconnection: keep-alive\r\n\r\n";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII backslash byte `'\\'`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII dot byte `'.'`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII percent byte `'%'`.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII semicolon byte `';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// Sentinel returned by [`HEX_NIBBLE_LUT`] for non-hexadecimal bytes (`0xFF`).
pub(crate) const HEX_INVALID: u8 = 0xFF;

/// 256-entry branchless ASCII hexadecimal nibble decoder (`0..=15`, or `0xFF` if invalid).
pub(crate) const HEX_NIBBLE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [HEX_INVALID; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        if ch >= b'0' && ch <= b'9' {
            lut[b] = ch - b'0';
        } else if ch >= b'a' && ch <= b'f' {
            lut[b] = ch - b'a' + 10;
        } else if ch >= b'A' && ch <= b'F' {
            lut[b] = ch - b'A' + 10;
        }
        b += 1;
    }
    lut
};

/// SWAR broadcast of `0x01` per lane for 8-byte parallel scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x80` per lane for 8-byte parallel scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `0x20` per lane for `< 0x20` control-byte detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `0x7F` per lane for DEL detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast of `b'.'` (`0x2E`) per lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DOT: u64 = 0x2E2E_2E2E_2E2E_2E2E;

/// SWAR broadcast of `b'%'` (`0x25`) per lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_PERCENT: u64 = 0x2525_2525_2525_2525;

/// SWAR broadcast of `b'\\'` (`0x5C`) per lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast of `b';'` (`0x3B`) per lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SEMICOLON: u64 = 0x3B3B_3B3B_3B3B_3B3B;

/// SWAR broadcast of `b'/'` (`0x2F`) per lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SLASH: u64 = 0x2F2F_2F2F_2F2F_2F2F;

/// Error display prefix for invalid rule path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "path-traversal-guard rule path must start with '/': ";

/// Error display prefix for out-of-range `max_segment_depth`.
pub(crate) const ERR_INVALID_MAX_DEPTH: &str =
    "path-traversal-guard max_segment_depth must be within 1..=256: ";

/// Error display prefix for duplicate path rules.
pub(crate) const ERR_DUPLICATE_RULE: &str = "duplicate path-traversal-guard path rule: ";

/// Error display message for repeated global plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-path-traversal-guard is already initialized";
