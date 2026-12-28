use super::*;

/// Parsed IPv4 or IPv6 CIDR block used to authorize trusted upstream reverse proxies.
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct CidrRange {
    /// Canonical network base address with host bits masked off.
    #[get(type(copy))]
    pub(crate) network: IpAddr,
    /// CIDR prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    #[get(type(copy))]
    pub(crate) prefix_len: u8,
}

/// Single parsed RFC 7239 `Forwarded` element (`for=`, `proto=`, `host=`, `by=`).
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct ForwardedElement {
    /// Raw `for` parameter value (IPv4, IPv6, or obfuscated token).
    pub(crate) for_node: Option<String>,
    /// Parsed canonical IP address extracted from `for`, when not obfuscated or `unknown`.
    #[get(type(copy))]
    pub(crate) for_ip: Option<IpAddr>,
    /// Validated `proto` scheme parameter, if present.
    pub(crate) proto: Option<String>,
    /// Validated `host` parameter, if present.
    pub(crate) host: Option<String>,
    /// Raw `by` parameter value, if present.
    pub(crate) by_node: Option<String>,
}

/// Resolved proxy-chain attribution metadata stored in [`Context`] under [`ATTR_FORWARDED_INFO`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct ForwardedInfo {
    /// Resolved canonical client IP address (authentic first untrusted hop, or direct peer IP).
    #[get(type(copy))]
    pub(crate) client_ip: Option<IpAddr>,
    /// Canonical direct socket peer IP address observed on the transport stream.
    #[get(type(copy))]
    pub(crate) peer_ip: Option<IpAddr>,
    /// Resolved client protocol scheme (e.g., `"https"`), when trusted and valid.
    pub(crate) proto: Option<String>,
    /// Resolved client host (`host[:port]`), when trusted and valid.
    pub(crate) host: Option<String>,
    /// Resolution source (`DirectPeer`, `Rfc7239`, `XForwardedFor`, or `XRealIp`).
    #[get(type(copy))]
    pub(crate) source: ForwardedSource,
    /// Total forwarding hops inspected in the trusted chain (`0` for direct peer).
    #[get(type(copy))]
    pub(crate) hop_count: usize,
    /// Number of trusted proxies traversed including the immediate socket peer (`0` if peer untrusted).
    #[get(type(copy))]
    pub(crate) trusted_chain_len: usize,
    /// `true` when an untrusted peer supplied forwarding headers (potential spoofing attempt).
    #[get(type(copy))]
    pub(crate) spoofed: bool,
}

/// Declarative configuration compiled into an immutable [`ForwardedEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ForwardedConfig {
    /// Operating mode ([`ForwardedMode::Enforce`] or [`ForwardedMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: ForwardedMode,
    /// Header precedence order (`Rfc7239First`, `XForwardedFirst`, `Rfc7239Only`, `XForwardedOnly`).
    #[get(type(copy))]
    pub(crate) precedence: ForwardedPrecedence,
    /// Built-in trusted proxy network preset.
    #[get(type(copy))]
    pub(crate) trusted_preset: TrustedProxyPreset,
    /// Additional custom trusted proxy CIDR strings (e.g. `"10.20.0.0/16"`, `"2001:db8::/32"`).
    pub(crate) custom_cidrs: Vec<String>,
    /// Maximum trusted proxy hops peeled right-to-left before stopping.
    #[get(type(copy))]
    pub(crate) max_trusted_hops: usize,
    /// Whether `X-Real-IP` is trusted as fallback when `X-Forwarded-For` is absent.
    #[get(type(copy))]
    pub(crate) trust_x_real_ip: bool,
    /// Whether spoofed forwarding headers from untrusted peers are stripped in `Enforce` mode.
    #[get(type(copy))]
    pub(crate) strip_spoofed_headers: bool,
    /// Exact request paths bypassed without header resolution or stripping.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded request path prefixes bypassed without header resolution or stripping.
    pub(crate) exclude_prefixes: Vec<String>,
    /// HTTP methods bypassed without header resolution or stripping.
    pub(crate) exclude_methods: Vec<Method>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ForwardedMetricsSnapshot {
    /// Total requests resolved from RFC 7239 `Forwarded`.
    #[get(type(copy))]
    pub(crate) resolved_rfc7239: u64,
    /// Total requests resolved from `X-Forwarded-*` or `X-Real-IP`.
    #[get(type(copy))]
    pub(crate) resolved_x_forwarded: u64,
    /// Total requests received from an untrusted or absent socket peer.
    #[get(type(copy))]
    pub(crate) direct_untrusted_peer: u64,
    /// Total untrusted requests whose spoofed forwarding headers were stripped.
    #[get(type(copy))]
    pub(crate) spoofed_stripped: u64,
    /// Total malformed or CTL-tainted forwarding headers ignored safely.
    #[get(type(copy))]
    pub(crate) malformed_ignored: u64,
    /// Total requests skipped due to path, prefix, or method exclusions.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Thread-safe cloneable handle to a compiled forwarded-header resolution engine.
#[derive(Clone)]
pub struct ForwardedEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ForwardedEngineInner>,
}

/// Process-wide lifecycle and [`Context`] accessor namespace for [`ForwardedRequestHook`].
pub struct ForwardedPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-116`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-116)]
pub struct ForwardedRequestHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ForwardedTelemetryStripe {
    /// Requests resolved via RFC 7239 `Forwarded`.
    pub(crate) resolved_rfc7239: AtomicU64,
    /// Requests resolved via `X-Forwarded-*` / `X-Real-IP`.
    pub(crate) resolved_x_forwarded: AtomicU64,
    /// Requests arriving from an untrusted peer.
    pub(crate) direct_untrusted_peer: AtomicU64,
    /// Untrusted requests whose spoofed headers were stripped.
    pub(crate) spoofed_stripped: AtomicU64,
    /// Malformed forwarding headers safely ignored.
    pub(crate) malformed_ignored: AtomicU64,
    /// Requests bypassed by path/prefix/method exclusions.
    pub(crate) skipped: AtomicU64,
}

/// Compact zero-allocation RFC 7239 hop used by [`ForwardedEngine::resolve_rfc7239`] without unused node fields.
#[derive(Default)]
pub(crate) struct CompactForwardedHop<'a> {
    /// Parsed canonical IP address extracted from `for`.
    pub(crate) for_ip: Option<IpAddr>,
    /// Validated `proto` scheme parameter.
    pub(crate) proto: Option<Cow<'a, str>>,
    /// Validated `host` parameter.
    pub(crate) host: Option<Cow<'a, str>>,
}

/// Zero-allocation borrowed RFC 7239 element produced by [`parse_rfc7239_stream`].
#[derive(Default)]
pub(crate) struct ForwardedElementRef<'a> {
    /// Raw `for` parameter value (borrowed when unescaped).
    pub(crate) for_node: Option<Cow<'a, str>>,
    /// Parsed canonical IP address extracted from `for`.
    pub(crate) for_ip: Option<IpAddr>,
    /// Validated `proto` scheme parameter (static slice for common schemes, owned for custom).
    pub(crate) proto: Option<Cow<'a, str>>,
    /// Validated `host` parameter (borrowed when unescaped).
    pub(crate) host: Option<Cow<'a, str>>,
    /// Raw `by` parameter value (borrowed when unescaped).
    pub(crate) by_node: Option<Cow<'a, str>>,
}

/// Precompiled bitmask tables for fast `O(N)` zero-allocation IPv4 and IPv6 CIDR matching.
pub(crate) struct CompiledTrustedProxies {
    /// Inline IPv4 `(network, mask)` rules covering loopback and RFC 1918 presets without indirection.
    pub(crate) v4_inline: [Ipv4CidrRule; INLINE_CIDR_V4_CAP],
    /// Number of active inline IPv4 rules (`0..=INLINE_CIDR_V4_CAP`).
    pub(crate) v4_inline_len: usize,
    /// Overflow IPv4 rules beyond [`INLINE_CIDR_V4_CAP`].
    pub(crate) v4_extra: Box<[Ipv4CidrRule]>,
    /// Inline IPv6 `(network, mask)` rules covering loopback and private presets without indirection.
    pub(crate) v6_inline: [Ipv6CidrRule; INLINE_CIDR_V6_CAP],
    /// Number of active inline IPv6 rules (`0..=INLINE_CIDR_V6_CAP`).
    pub(crate) v6_inline_len: usize,
    /// Overflow IPv6 rules beyond [`INLINE_CIDR_V6_CAP`].
    pub(crate) v6_extra: Box<[Ipv6CidrRule]>,
}

/// Borrowed forwarding header references extracted in a single pass over compact request maps.
#[derive(Clone, Copy, Default)]
pub(crate) struct ExtractedForwardHeaders<'a> {
    /// Borrowed `forwarded` header values.
    pub(crate) forwarded: Option<&'a VecDeque<String>>,
    /// Borrowed `x-forwarded-for` header values.
    pub(crate) xff: Option<&'a VecDeque<String>>,
    /// Borrowed `x-forwarded-proto` header values.
    pub(crate) x_proto: Option<&'a VecDeque<String>>,
    /// Borrowed `x-forwarded-host` header values.
    pub(crate) x_host: Option<&'a VecDeque<String>>,
    /// Borrowed `x-real-ip` header values.
    pub(crate) x_real_ip: Option<&'a VecDeque<String>>,
}

/// Shared immutable compiled state backing [`ForwardedEngine`].
pub(crate) struct ForwardedEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: ForwardedMode,
    /// Precedence order between RFC 7239 and `X-Forwarded-*`.
    pub(crate) precedence: ForwardedPrecedence,
    /// Precompiled trusted proxy CIDR bitmasks.
    pub(crate) trusted: CompiledTrustedProxies,
    /// Maximum trusted proxy hops walked right-to-left.
    pub(crate) max_trusted_hops: usize,
    /// Whether `X-Real-IP` is accepted as fallback.
    pub(crate) trust_x_real_ip: bool,
    /// Whether spoofed forwarding headers from untrusted peers are stripped in `Enforce` mode.
    pub(crate) strip_spoofed_headers: bool,
    /// Exact excluded request paths.
    pub(crate) exclude_paths: Box<[String]>,
    /// 64-bit length bitmask over exact excluded paths.
    pub(crate) exclude_exact_len_mask: u64,
    /// 256-bit first-byte-after-slash mask over exact excluded paths.
    pub(crate) exclude_exact_first_mask: [u64; 4],
    /// Whether `"/"` is an exact excluded path.
    pub(crate) exclude_has_root_exact: bool,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// 256-bit first-byte-after-slash mask over non-root excluded prefixes.
    pub(crate) exclude_prefix_first_mask: [u64; 4],
    /// Whether `"/"` is an excluded prefix.
    pub(crate) exclude_has_root_prefix: bool,
    /// Bitmask of excluded HTTP methods for `O(1)` lookup.
    pub(crate) exclude_methods_mask: u16,
    /// Precomputed flag indicating whether any exclusion rule is configured.
    pub(crate) has_exclusions: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ForwardedTelemetryStripe; TELEMETRY_STRIPES]>,
}
