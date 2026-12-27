/// [`hyperlane::Context`] attribute key storing the resolved [`crate::ProxyClientInfo`].
pub const ATTR_PROXY_CLIENT_INFO: &str = "hyperlane.proxy_protocol.client_info";

/// Maximum legal byte length of an HAProxy PROXY Protocol v1 header line including `\r\n`.
pub const PROXY_V1_MAX_LEN: usize = 107;

/// Fixed 12-byte binary signature introducing an HAProxy PROXY Protocol v2 header.
pub const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Fixed byte length of the PROXY Protocol v2 header prefix before address and TLV payload.
pub const PROXY_V2_HEADER_LEN: usize = 16;

/// PROXY Protocol v2 TLV type carrying negotiated ALPN bytes.
pub const PP2_TYPE_ALPN: u8 = 0x01;

/// PROXY Protocol v2 TLV type carrying the host authority / SNI string.
pub const PP2_TYPE_AUTHORITY: u8 = 0x02;

/// PROXY Protocol v2 TLV type carrying the 32-bit Castagnoli CRC32C checksum.
pub const PP2_TYPE_CRC32C: u8 = 0x03;

/// PROXY Protocol v2 TLV type carrying padding bytes ignored by receivers.
pub const PP2_TYPE_NOOP: u8 = 0x04;

/// PROXY Protocol v2 TLV type carrying TLS/SSL connection metadata and sub-TLVs.
pub const PP2_TYPE_SSL: u8 = 0x20;

/// PROXY Protocol v2 SSL sub-TLV type carrying the negotiated TLS version string.
pub const PP2_SUBTYPE_SSL_VERSION: u8 = 0x21;

/// PROXY Protocol v2 SSL sub-TLV type carrying the peer certificate Common Name.
pub const PP2_SUBTYPE_SSL_CN: u8 = 0x22;

/// PROXY Protocol v2 SSL sub-TLV type carrying the negotiated cipher suite name.
pub const PP2_SUBTYPE_SSL_CIPHER: u8 = 0x23;

/// PROXY Protocol v2 TLV type carrying the Linux network namespace path.
pub const PP2_TYPE_NETNS: u8 = 0x30;

/// Default maximum trusted proxy hops peeled right-to-left from forwarding headers.
pub const DEFAULT_MAX_TRUSTED_HOPS: usize = 4;

/// Default `Content-Type` header emitted on strict rejection responses.
pub const DEFAULT_PROXY_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted when rejecting a malformed PROXY header in strict mode.
pub const DEFAULT_PROXY_MALFORMED_BODY: &[u8] = b"Bad Proxy Protocol Header";

/// Default response body emitted when rejecting proxy headers from an untrusted peer in strict mode.
pub const DEFAULT_PROXY_UNTRUSTED_BODY: &[u8] = b"Untrusted Proxy Peer";

/// Maximum attribute map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Keep-alive slot sentinel indicating no pending rejection.
pub(crate) const PENDING_REJECT_NONE: u8 = 0;

/// Keep-alive slot value indicating a pending malformed-header rejection.
pub(crate) const PENDING_REJECT_MALFORMED: u8 = 1;

/// Keep-alive slot value indicating a pending untrusted-peer rejection.
pub(crate) const PENDING_REJECT_UNTRUSTED: u8 = 2;

/// Number of cache-line-aligned per-thread telemetry counter stripes (power of two).
pub(crate) const PROXY_PROTOCOL_METRIC_STRIPES: usize = 32;

/// Internal [`hyperlane::Context`] attribute key staging a synchronous rejection for async flush.
pub(crate) const ATTR_PROXY_REJECT_PENDING: &str = "hyperlane.proxy_protocol.reject_pending";

/// Lowercased `X-Forwarded-Proto` header key inspected behind trusted proxies.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercased `X-Forwarded-Host` header key inspected behind trusted proxies.
pub(crate) const HEADER_X_FORWARDED_HOST: &str = "x-forwarded-host";

/// Canonical `PROXY ` ASCII prefix starting every PROXY Protocol v1 line.
pub(crate) const PROXY_V1_PREFIX: &[u8] = b"PROXY ";

/// PROXY Protocol v1 protocol token for IPv4 TCP.
pub(crate) const PROXY_V1_TCP4: &[u8] = b"TCP4";

/// PROXY Protocol v1 protocol token for IPv6 TCP.
pub(crate) const PROXY_V1_TCP6: &[u8] = b"TCP6";

/// PROXY Protocol v1 protocol token for unknown transport/addresses.
pub(crate) const PROXY_V1_UNKNOWN: &[u8] = b"UNKNOWN";

/// Required CRLF terminator at the end of every PROXY Protocol v1 line.
pub(crate) const PROXY_V1_CRLF: &[u8] = b"\r\n";

/// PROXY Protocol v2 version nibble shifted into the high 4 bits (`0x20`).
pub(crate) const PROXY_V2_VERSION_MASK: u8 = 0xF0;

/// Expected PROXY Protocol v2 version nibble (`2 << 4`).
pub(crate) const PROXY_V2_VERSION_BITS: u8 = 0x20;

/// PROXY Protocol v2 command mask in the low 4 bits (`0x0F`).
pub(crate) const PROXY_V2_COMMAND_MASK: u8 = 0x0F;

/// PROXY Protocol v2 IPv4 address block byte length (`4 + 4 + 2 + 2`).
pub(crate) const PROXY_V2_IPV4_ADDR_LEN: usize = 12;

/// PROXY Protocol v2 IPv6 address block byte length (`16 + 16 + 2 + 2`).
pub(crate) const PROXY_V2_IPV6_ADDR_LEN: usize = 36;

/// PROXY Protocol v2 UNIX socket address block byte length (`108 + 108`).
pub(crate) const PROXY_V2_UNIX_ADDR_LEN: usize = 216;

/// PROXY Protocol v2 single UNIX socket path slot length.
pub(crate) const PROXY_V2_UNIX_PATH_LEN: usize = 108;

/// Castagnoli CRC32C reflected polynomial (`0x82F6_3B78`).
pub(crate) const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Precomputed 256-entry Castagnoli CRC32C lookup table.
pub(crate) const CRC32C_TABLE: [u32; 256] = {
    let mut table: [u32; 256] = [0u32; 256];
    let mut i: usize = 0;
    while i < 256 {
        let mut crc: u32 = i as u32;
        let mut bit: usize = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Precomputed slice-by-8 Castagnoli CRC32C lookup tables (`8 x 256` entries) for 8-byte pipelined updates.
pub(crate) const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables: [[u32; 256]; 8] = [[0u32; 256]; 8];
    tables[0] = CRC32C_TABLE;
    let mut t: usize = 1;
    while t < 8 {
        let mut j: usize = 0;
        while j < 256 {
            let prev: u32 = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ CRC32C_TABLE[(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

/// Sentinel byte in [`HEX_DECODE_LUT`] marking non-hexadecimal inputs.
pub(crate) const HEX_INVALID: u8 = 0xFF;

/// Branchless 256-byte ASCII hexadecimal digit lookup table.
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [HEX_INVALID; 256];
    let mut i: usize = 0;
    while i < 10 {
        lut[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut j: usize = 0;
    while j < 6 {
        lut[b'a' as usize + j] = (10 + j) as u8;
        lut[b'A' as usize + j] = (10 + j) as u8;
        j += 1;
    }
    lut
};

/// Lowercase `for=` parameter key inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PARAM_FOR: &str = "for";

/// Lowercase `proto=` parameter key inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PARAM_PROTO: &str = "proto";

/// Lowercase `host=` parameter key inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PARAM_HOST: &str = "host";

/// Maximum stack-decoded PROXY Protocol v2 header bytes from a hex-encoded request header.
pub(crate) const MAX_HEX_PROXY_HEADER_BYTES: usize = 512;

/// Error message for truncated PROXY Protocol frames.
pub(crate) const ERR_INCOMPLETE: &str = "incomplete proxy protocol header";

/// Error message for missing or invalid PROXY Protocol magic signature.
pub(crate) const ERR_INVALID_SIGNATURE: &str = "invalid proxy protocol signature";

/// Error message for unsupported PROXY Protocol version nibbles.
pub(crate) const ERR_INVALID_VERSION: &str = "invalid proxy protocol version";

/// Error message for unknown PROXY Protocol v2 command codes.
pub(crate) const ERR_INVALID_COMMAND: &str = "invalid proxy protocol command";

/// Error message for unsupported PROXY Protocol address family or transport codes.
pub(crate) const ERR_INVALID_FAMILY: &str = "invalid proxy protocol address family or transport";

/// Error message for malformed IP or socket addresses inside PROXY headers.
pub(crate) const ERR_INVALID_ADDRESS: &str = "invalid proxy protocol address";

/// Error message for malformed or out-of-range TCP/UDP ports inside PROXY headers.
pub(crate) const ERR_INVALID_PORT: &str = "invalid proxy protocol port";

/// Error message for inconsistent PROXY v2 payload length fields.
pub(crate) const ERR_INVALID_LENGTH: &str = "invalid proxy protocol payload length";

/// Error message for truncated or malformed PROXY v2 TLV extensions.
pub(crate) const ERR_INVALID_TLV: &str = "invalid proxy protocol TLV extension";

/// Error message for failed Castagnoli CRC32C checksum verification.
pub(crate) const ERR_CRC32C_MISMATCH: &str = "proxy protocol CRC32C checksum mismatch";

/// Error message for PROXY v1 lines exceeding [`PROXY_V1_MAX_LEN`] bytes.
pub(crate) const ERR_LINE_TOO_LONG: &str = "proxy protocol v1 line exceeds 107 bytes";

/// Error message prefix for invalid CIDR specifications.
pub(crate) const ERR_INVALID_CIDR_PREFIX: &str = "invalid CIDR specification: ";

/// Diagnostic label for direct transport peer attribution.
pub(crate) const LABEL_SOURCE_PEER: &str = "peer";

/// Diagnostic label for PROXY Protocol v1 attribution.
pub(crate) const LABEL_SOURCE_V1: &str = "proxy_v1";

/// Diagnostic label for PROXY Protocol v2 attribution.
pub(crate) const LABEL_SOURCE_V2: &str = "proxy_v2";

/// Diagnostic label for RFC 7239 `Forwarded` attribution.
pub(crate) const LABEL_SOURCE_FORWARDED: &str = "forwarded";

/// Diagnostic label for `X-Forwarded-For` attribution.
pub(crate) const LABEL_SOURCE_XFF: &str = "x_forwarded_for";

/// Diagnostic label for `X-Real-IP` attribution.
pub(crate) const LABEL_SOURCE_X_REAL_IP: &str = "x_real_ip";
