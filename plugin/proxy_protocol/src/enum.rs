/// HAProxy PROXY Protocol wire version.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProxyVersion {
    /// Text-based PROXY Protocol version 1 (`PROXY TCP4/TCP6/UNKNOWN ... \r\n`).
    V1,
    /// Binary PROXY Protocol version 2 with optional TLV extensions.
    V2,
}

/// PROXY Protocol command mode encoded in a header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProxyCommand {
    /// Connection initiated by the proxy itself (health check / local traffic).
    Local,
    /// Connection proxied on behalf of an external client.
    Proxy,
}

/// Network address family carried in a PROXY Protocol header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProxyAddressFamily {
    /// Unspecified address family (`AF_UNSPEC` / `UNKNOWN`).
    Unspec,
    /// IPv4 (`AF_INET` / `TCP4`).
    Inet,
    /// IPv6 (`AF_INET6` / `TCP6`).
    Inet6,
    /// UNIX domain socket (`AF_UNIX`).
    Unix,
}

/// Transport protocol carried in a PROXY Protocol header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProxyTransport {
    /// Unspecified transport protocol (`UNSPEC`).
    Unspec,
    /// Stream-oriented transport (`SOCK_STREAM` / TCP).
    Stream,
    /// Datagram-oriented transport (`SOCK_DGRAM` / UDP).
    Dgram,
}

/// Provenance describing how [`crate::ProxyClientInfo`] was resolved for a request.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ProxySource {
    /// Direct transport socket peer (no trusted proxy override applied).
    Peer,
    /// Parsed from a verified HAProxy PROXY Protocol v1 header.
    ProxyProtocolV1,
    /// Parsed from a verified HAProxy PROXY Protocol v2 binary header.
    ProxyProtocolV2,
    /// Resolved via RFC 7239 `Forwarded` right-to-left peeling from a trusted proxy.
    Forwarded,
    /// Resolved via `X-Forwarded-For` right-to-left peeling from a trusted proxy.
    XForwardedFor,
    /// Resolved via `X-Real-IP` from a trusted proxy.
    XRealIp,
}

/// Strict rejection reason staged between synchronous hook evaluation and async wire flush.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingRejectKind {
    /// Reject with configured malformed-header response (`400 Bad Request` by default).
    Malformed,
    /// Reject with configured untrusted-peer response (`403 Forbidden` by default).
    Untrusted,
}

/// Errors produced when parsing PROXY Protocol headers or CIDR specifications.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProxyProtocolError {
    /// Input slice does not yet contain a complete PROXY header.
    Incomplete,
    /// Input does not begin with a valid PROXY v1 prefix or PROXY v2 12-byte magic signature.
    InvalidSignature,
    /// Unsupported PROXY Protocol version nibble.
    InvalidVersion,
    /// Unknown PROXY Protocol v2 command code.
    InvalidCommand,
    /// Unsupported address family or transport protocol combination.
    InvalidAddressFamily,
    /// Malformed IPv4, IPv6, or UNIX address field.
    InvalidAddress,
    /// Malformed or out-of-range port number.
    InvalidPort,
    /// Declared payload length is smaller than the address block for the family.
    InvalidLength,
    /// Malformed or truncated TLV extension.
    InvalidTlv,
    /// Castagnoli CRC32C checksum in `PP2_TYPE_CRC32C` did not match the header bytes.
    Crc32cMismatch,
    /// PROXY v1 header exceeded the HAProxy 107-byte hard limit.
    LineTooLong,
    /// Malformed CIDR prefix specification.
    InvalidCidr(String),
}
