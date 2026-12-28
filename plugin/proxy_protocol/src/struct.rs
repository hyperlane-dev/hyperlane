use super::*;

/// Parsed TLS/SSL metadata extracted from a PROXY Protocol v2 `PP2_TYPE_SSL` TLV.
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct ProxySslInfo {
    /// Raw `PP2_CLIENT_*` bitmask from the SSL TLV header.
    #[get(type(copy))]
    pub(crate) client_flags: u8,
    /// Peer certificate verification result (`0` indicates verified).
    #[get(type(copy))]
    pub(crate) verify: u32,
    /// Optional TLS protocol version string from `PP2_SUBTYPE_SSL_VERSION`.
    pub(crate) version: Option<String>,
    /// Optional peer certificate Common Name from `PP2_SUBTYPE_SSL_CN`.
    pub(crate) common_name: Option<String>,
    /// Optional negotiated cipher suite name from `PP2_SUBTYPE_SSL_CIPHER`.
    pub(crate) cipher: Option<String>,
}

/// Raw TLV extension preserved from a PROXY Protocol v2 header.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ProxyTlv {
    /// TLV type tag byte (`PP2_TYPE_*`).
    #[get(type(copy))]
    pub(crate) kind: u8,
    /// Raw TLV payload bytes.
    pub(crate) value: Vec<u8>,
}

/// Decoded HAProxy PROXY Protocol v1 or v2 header.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ProxyHeader {
    /// Wire protocol version (`V1` or `V2`).
    #[get(type(copy))]
    pub(crate) version: ProxyVersion,
    /// Command mode (`Local` or `Proxy`).
    #[get(type(copy))]
    pub(crate) command: ProxyCommand,
    /// Address family (`Unspec`, `Inet`, `Inet6`, or `Unix`).
    #[get(type(copy))]
    pub(crate) family: ProxyAddressFamily,
    /// Transport protocol (`Unspec`, `Stream`, or `Dgram`).
    #[get(type(copy))]
    pub(crate) transport: ProxyTransport,
    /// Client source IP address for `Inet` and `Inet6` headers.
    #[get(type(copy))]
    pub(crate) source_ip: Option<IpAddr>,
    /// Destination proxy IP address for `Inet` and `Inet6` headers.
    #[get(type(copy))]
    pub(crate) destination_ip: Option<IpAddr>,
    /// Client source port for `Inet` and `Inet6` headers.
    #[get(type(copy))]
    pub(crate) source_port: Option<u16>,
    /// Destination proxy port for `Inet` and `Inet6` headers.
    #[get(type(copy))]
    pub(crate) destination_port: Option<u16>,
    /// UNIX source socket path for `Unix` headers.
    pub(crate) unix_source: Option<String>,
    /// UNIX destination socket path for `Unix` headers.
    pub(crate) unix_destination: Option<String>,
    /// Optional ALPN protocol identifier from `PP2_TYPE_ALPN`.
    pub(crate) alpn: Option<Vec<u8>>,
    /// Optional host authority / SNI string from `PP2_TYPE_AUTHORITY`.
    pub(crate) authority: Option<String>,
    /// Optional Linux network namespace path from `PP2_TYPE_NETNS`.
    pub(crate) netns: Option<String>,
    /// Optional decoded TLS/SSL metadata from `PP2_TYPE_SSL`.
    pub(crate) ssl: Option<ProxySslInfo>,
    /// Whether a `PP2_TYPE_CRC32C` TLV was present and verified.
    #[get(type(copy))]
    pub(crate) crc32c_verified: bool,
    /// All raw TLV extensions decoded from a PROXY v2 header.
    pub(crate) tlvs: Vec<ProxyTlv>,
}

/// Namespace for zero-allocation HAProxy PROXY Protocol v1/v2 parsing, encoding, and CRC32C helpers.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProxyProtocolParser;

/// Parsed IPv4 or IPv6 CIDR prefix entry stored in compact masked integer form.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProxyCidrNet {
    /// True for IPv4 networks, false for IPv6 networks.
    pub(crate) is_v4: bool,
    /// Masked IPv4 network prefix (`0` when `is_v4` is false).
    pub(crate) v4_net: u32,
    /// IPv4 bitmask (`0` when `is_v4` is false).
    pub(crate) v4_mask: u32,
    /// Masked IPv6 network prefix (`0` when `is_v4` is true).
    pub(crate) v6_net: u128,
    /// IPv6 bitmask (`0` when `is_v4` is true).
    pub(crate) v6_mask: u128,
    /// Prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub(crate) prefix_len: u8,
}

/// Compact cache-resident IPv4 `u32` and IPv6 `u128` bitmask table for trusted proxy lookup.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxyCidrTable {
    /// IPv4 `(masked_network, mask)` pairs.
    pub(crate) v4: Box<[(u32, u32)]>,
    /// IPv6 `(masked_network, mask)` pairs.
    pub(crate) v6: Box<[(u128, u128)]>,
}

/// Verified client attribution metadata attached to [`hyperlane::Context`] under [`ATTR_PROXY_CLIENT_INFO`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ProxyClientInfo {
    /// Resolved canonical client IP address (with IPv4-mapped IPv6 normalized to IPv4).
    #[get(type(copy))]
    pub(crate) client_ip: IpAddr,
    /// Resolved client source port when supplied by PROXY Protocol v1/v2 or `Forwarded`.
    #[get(type(copy))]
    pub(crate) client_port: Option<u16>,
    /// Direct transport socket peer IP address, when available.
    #[get(type(copy))]
    pub(crate) peer_ip: Option<IpAddr>,
    /// Resolved client scheme (`http`/`https`) when provided by a trusted proxy.
    pub(crate) scheme: Option<String>,
    /// Resolved client host authority / SNI when provided by a trusted proxy.
    pub(crate) authority: Option<String>,
    /// Provenance describing which header or protocol yielded `client_ip`.
    #[get(type(copy))]
    pub(crate) source: ProxySource,
    /// `true` when client attribution was accepted from a configured trusted proxy peer.
    #[get(type(copy))]
    pub(crate) verified_by_trusted_proxy: bool,
}

/// Point-in-time snapshot of lock-free [`ProxyProtocolEngine`] telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ProxyProtocolMetricsSnapshot {
    /// Total PROXY Protocol v1 headers parsed.
    #[get(type(copy))]
    pub(crate) v1_parsed: u64,
    /// Total PROXY Protocol v2 binary headers parsed.
    #[get(type(copy))]
    pub(crate) v2_parsed: u64,
    /// Total requests attributed via `Forwarded`, `X-Forwarded-For`, or `X-Real-IP`.
    #[get(type(copy))]
    pub(crate) forwarded_resolved: u64,
    /// Total requests whose proxy headers were ignored (or rejected) due to untrusted peer IP.
    #[get(type(copy))]
    pub(crate) untrusted_ignored: u64,
    /// Total malformed PROXY headers rejected or failed during parsing.
    #[get(type(copy))]
    pub(crate) rejected_malformed: u64,
}

/// User-facing configuration for [`ProxyProtocolEngine`] and [`ProxyProtocolPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ProxyProtocolConfig {
    /// Trusted proxy CIDR networks allowed to supply PROXY Protocol or forwarding headers.
    pub(crate) trusted_proxies: Vec<ProxyCidrNet>,
    /// Maximum number of trusted proxy hops peeled right-to-left (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_trusted_hops: usize,
    /// Whether RFC 7239 `Forwarded` headers from trusted proxies are honored.
    #[get(type(copy))]
    pub(crate) trust_forwarded: bool,
    /// Whether `X-Forwarded-For` headers from trusted proxies are honored.
    #[get(type(copy))]
    pub(crate) trust_x_forwarded_for: bool,
    /// Whether `X-Real-IP` headers from trusted proxies are honored as fallback.
    #[get(type(copy))]
    pub(crate) trust_x_real_ip: bool,
    /// Optional request header carrying an ASCII PROXY v1 line or hex-encoded PROXY v2 header.
    pub(crate) proxy_header_name: Option<String>,
    /// Reject requests carrying malformed PROXY headers with `reject_malformed_status`.
    #[get(type(copy))]
    pub(crate) strict_malformed: bool,
    /// Reject requests carrying proxy/forwarding headers from untrusted peers with `reject_untrusted_status`.
    #[get(type(copy))]
    pub(crate) strict_untrusted: bool,
    /// Whether `PP2_TYPE_CRC32C` checksums are enforced on PROXY v2 headers.
    #[get(type(copy))]
    pub(crate) verify_crc32c: bool,
    /// HTTP status emitted on strict malformed-header rejections (`400 Bad Request` by default).
    #[get(type(copy))]
    pub(crate) reject_malformed_status: HttpStatus,
    /// HTTP status emitted on strict untrusted-peer rejections (`403 Forbidden` by default).
    #[get(type(copy))]
    pub(crate) reject_untrusted_status: HttpStatus,
    /// `Content-Type` header emitted on strict rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body emitted on strict malformed-header rejections.
    pub(crate) reject_malformed_body: Vec<u8>,
    /// Response body emitted on strict untrusted-peer rejections.
    pub(crate) reject_untrusted_body: Vec<u8>,
}

/// Single cache-line-aligned per-thread telemetry counter stripe for [`ProxyProtocolMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct ProxyProtocolMetricStripe {
    /// Total PROXY Protocol v1 headers parsed on this stripe.
    pub(crate) v1_parsed: AtomicU64,
    /// Total PROXY Protocol v2 headers parsed on this stripe.
    pub(crate) v2_parsed: AtomicU64,
    /// Total requests attributed via forwarding headers on this stripe.
    pub(crate) forwarded_resolved: AtomicU64,
    /// Total untrusted proxy headers ignored or rejected on this stripe.
    pub(crate) untrusted_ignored: AtomicU64,
    /// Total malformed PROXY headers rejected on this stripe.
    pub(crate) rejected_malformed: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic telemetry counters for [`ProxyProtocolEngine`].
#[derive(Debug)]
pub(crate) struct ProxyProtocolMetrics {
    /// Per-thread counter stripes summed lazily during [`ProxyProtocolEngine::metrics`].
    pub(crate) stripes: Box<[ProxyProtocolMetricStripe; PROXY_PROTOCOL_METRIC_STRIPES]>,
}

/// Precompiled zero-allocation PROXY Protocol & trusted-proxy attribution engine.
#[derive(Debug)]
pub struct ProxyProtocolEngine {
    /// Retained configuration.
    pub(crate) config: ProxyProtocolConfig,
    /// Compiled IPv4/IPv6 trusted proxy CIDR prefix-mask table.
    pub(crate) trusted_table: ProxyCidrTable,
    /// Pre-lowercased optional raw PROXY header name.
    pub(crate) proxy_header_lower: Option<String>,
    /// Prebuilt HTTP/1.1 wire bytes for strict malformed rejections.
    pub(crate) prebuilt_malformed_wire: Arc<[u8]>,
    /// Prebuilt HTTP/1.1 wire bytes for strict untrusted rejections.
    pub(crate) prebuilt_untrusted_wire: Arc<[u8]>,
    /// Cache-line-aligned atomic telemetry counters.
    pub(crate) metrics: ProxyProtocolMetrics,
}

/// Process-wide opt-in facade owning a compiled [`ProxyProtocolEngine`].
#[derive(Clone, Debug)]
pub struct ProxyProtocolPlugin {
    /// Shared compiled engine.
    pub(crate) engine: Arc<ProxyProtocolEngine>,
}

/// Keep-alive reusable attribute slot staging a synchronous proxy-protocol rejection kind.
pub(crate) struct PendingProxyRejectSlot {
    /// Atomic rejection kind (`0` = none, `1` = malformed, `2` = untrusted).
    pub(crate) kind: AtomicU8,
}

/// Borrowed proxy and forwarding headers extracted in one pass over incoming request headers.
#[derive(Default)]
pub(crate) struct ScannedProxyHeaders<'a> {
    /// Borrowed last custom raw PROXY Protocol header value, if configured and present.
    pub(crate) raw_proxy: Option<&'a str>,
    /// Borrowed RFC 7239 `Forwarded` header value list, if trusted and present.
    pub(crate) forwarded: Option<&'a VecDeque<String>>,
    /// Borrowed `X-Forwarded-For` header value list, if trusted and present.
    pub(crate) xff: Option<&'a VecDeque<String>>,
    /// Borrowed last `X-Real-IP` header value, if trusted and present.
    pub(crate) x_real_ip: Option<&'a str>,
    /// Borrowed last `X-Forwarded-Proto` header value, if present.
    pub(crate) x_forwarded_proto: Option<&'a str>,
    /// Borrowed last `X-Forwarded-Host` header value, if present.
    pub(crate) x_forwarded_host: Option<&'a str>,
}

/// Opt-in [`ServerHook`] automatically registered at request middleware priority `-128`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-128)]
pub struct ProxyProtocolHook;
