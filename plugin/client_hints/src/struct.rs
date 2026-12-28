use super::*;

/// Longest-prefix segment-bounded path override rule for RFC 8942 Client Hints negotiation.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ClientHintsPathRule {
    /// Path prefix starting with `'/'` (for example `"/images"` or `"/api/v1"`).
    pub(crate) path_prefix: String,
    /// Hints advertised in `Accept-CH` for matching paths.
    pub(crate) accept_ch: Vec<ClientHint>,
    /// Critical hints advertised in `Critical-CH` for matching paths.
    pub(crate) critical_ch: Vec<ClientHint>,
    /// Optional legacy `Accept-CH-Lifetime` seconds for matching paths.
    #[get(type(copy))]
    pub(crate) lifetime_secs: Option<u64>,
    /// When `true`, suppresses all Client Hints response header and `Vary` mutations for matching paths.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Top-level RFC 8942 Client Hints configuration compiled into an immutable [`ClientHintsEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ClientHintsConfig {
    /// Client hints advertised in the `Accept-CH` response header.
    pub(crate) accept_ch: Vec<ClientHint>,
    /// Critical client hints advertised in the `Critical-CH` response header (automatically merged into `Accept-CH`).
    pub(crate) critical_ch: Vec<ClientHint>,
    /// Optional legacy `Accept-CH-Lifetime` response header value in seconds.
    #[get(type(copy))]
    pub(crate) lifetime_secs: Option<u64>,
    /// When `true`, merges negotiated client hint tokens into the response `Vary` header (deduplicated).
    #[get(type(copy))]
    pub(crate) merge_vary: bool,
    /// Explicit hints merged into `Vary` (empty derives automatically from `accept_ch` and `critical_ch`).
    pub(crate) vary_hints: Vec<ClientHint>,
    /// Enforces RFC 8942 §3.1 secure-context requirement (skips header injection on plain HTTP when `true`).
    #[get(type(copy))]
    pub(crate) only_on_https: bool,
    /// Trusts `X-Forwarded-Proto`, RFC 7239 `Forwarded`, `Front-End-Https`, and `X-Url-Scheme` for HTTPS detection.
    #[get(type(copy))]
    pub(crate) trust_forwarded_proto: bool,
    /// Preserves an existing route-supplied `Accept-CH` header instead of overwriting it when `true`.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Parses incoming client hint request headers into a typed [`ClientHintsSnapshot`] attribute when `true`.
    #[get(type(copy))]
    pub(crate) parse_request_hints: bool,
    /// Segment-bounded path override rules evaluated longest-prefix first.
    pub(crate) path_rules: Vec<ClientHintsPathRule>,
}

/// Typed snapshot of incoming RFC 8942 Client Hints parsed from a request and stored in [`hyperlane::Context`].
#[derive(Clone, Debug, Default, Getter, PartialEq)]
pub struct ClientHintsSnapshot {
    /// Raw `Sec-CH-UA` brand list string, if sent.
    #[get(type(clone))]
    pub(crate) ua: Option<String>,
    /// Parsed `Sec-CH-UA-Mobile` boolean (`?1` -> `true`, `?0` -> `false`), if sent and valid.
    #[get(type(copy))]
    pub(crate) mobile: Option<bool>,
    /// Unquoted `Sec-CH-UA-Platform` string, if sent.
    #[get(type(clone))]
    pub(crate) platform: Option<String>,
    /// Unquoted `Sec-CH-UA-Platform-Version` string, if sent.
    #[get(type(clone))]
    pub(crate) platform_version: Option<String>,
    /// Unquoted `Sec-CH-UA-Arch` string, if sent.
    #[get(type(clone))]
    pub(crate) arch: Option<String>,
    /// Unquoted `Sec-CH-UA-Bitness` string, if sent.
    #[get(type(clone))]
    pub(crate) bitness: Option<String>,
    /// Unquoted `Sec-CH-UA-Model` string, if sent.
    #[get(type(clone))]
    pub(crate) model: Option<String>,
    /// Raw `Sec-CH-UA-Full-Version-List` string, if sent.
    #[get(type(clone))]
    pub(crate) full_version_list: Option<String>,
    /// Parsed `Sec-CH-Prefers-Color-Scheme` preference, if sent and recognized.
    #[get(type(copy))]
    pub(crate) prefers_color_scheme: Option<ColorSchemePreference>,
    /// Parsed `Sec-CH-Prefers-Reduced-Motion` preference, if sent and recognized.
    #[get(type(copy))]
    pub(crate) prefers_reduced_motion: Option<ReducedMotionPreference>,
    /// Parsed `DPR` device pixel ratio, if sent and valid.
    #[get(type(copy))]
    pub(crate) dpr: Option<f32>,
    /// Parsed `Width` requested resource width in physical pixels, if sent and valid.
    #[get(type(copy))]
    pub(crate) width: Option<u32>,
    /// Parsed `Viewport-Width` layout viewport width in CSS pixels, if sent and valid.
    #[get(type(copy))]
    pub(crate) viewport_width: Option<u32>,
    /// Parsed `Device-Memory` approximate client RAM in GiB, if sent and valid.
    #[get(type(copy))]
    pub(crate) device_memory_gb: Option<f32>,
    /// `true` when `Save-Data: on` was sent by the client.
    #[get(type(copy))]
    pub(crate) save_data: bool,
    /// Parsed `RTT` estimated round-trip time in milliseconds, if sent and valid.
    #[get(type(copy))]
    pub(crate) rtt_ms: Option<u32>,
    /// Parsed `Downlink` estimated effective bandwidth in Mbps, if sent and valid.
    #[get(type(copy))]
    pub(crate) downlink_mbps: Option<f32>,
    /// Parsed `ECT` effective connection type, if sent and recognized.
    #[get(type(copy))]
    pub(crate) ect: Option<EffectiveConnectionType>,
    /// Number of recognized client hint headers successfully parsed on this request.
    #[get(type(copy))]
    pub(crate) hint_count: usize,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ClientHintsMetricsSnapshot {
    /// Total requests inspected by [`ClientHintsEngine::apply_request`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests carrying at least one recognized client hint header.
    #[get(type(copy))]
    pub(crate) hints_parsed: u64,
    /// Total requests carrying `Save-Data: on`.
    #[get(type(copy))]
    pub(crate) save_data_requests: u64,
    /// Total responses where `Accept-CH` was injected.
    #[get(type(copy))]
    pub(crate) accept_ch_injected: u64,
    /// Total responses where `Critical-CH` was injected.
    #[get(type(copy))]
    pub(crate) critical_ch_injected: u64,
    /// Total responses where `Vary` was injected or merged with client hints.
    #[get(type(copy))]
    pub(crate) vary_merged: u64,
    /// Total responses skipped because `only_on_https` was enabled on a non-HTTPS request.
    #[get(type(copy))]
    pub(crate) skipped_insecure: u64,
    /// Total responses matched by a [`ClientHintsPathRule`] override.
    #[get(type(copy))]
    pub(crate) path_overridden: u64,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ClientHintsTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total requests with parsed client hints.
    pub(crate) hints_parsed: AtomicU64,
    /// Total requests with `Save-Data: on`.
    pub(crate) save_data_requests: AtomicU64,
    /// Total `Accept-CH` header injections.
    pub(crate) accept_ch_injected: AtomicU64,
    /// Total `Critical-CH` header injections.
    pub(crate) critical_ch_injected: AtomicU64,
    /// Total `Vary` header injections or merges.
    pub(crate) vary_merged: AtomicU64,
    /// Total responses skipped due to insecure HTTP context.
    pub(crate) skipped_insecure: AtomicU64,
    /// Total responses matched by a path override rule.
    pub(crate) path_overridden: AtomicU64,
}

/// Zero-allocation stack-backed representation of parsed incoming RFC 8942 Client Hints.
pub(crate) struct StackClientHints {
    /// Stack byte arena storing short hint strings without heap allocation.
    pub(crate) str_buf: [MaybeUninit<u8>; 128],
    /// Active byte count written into `str_buf`.
    pub(crate) str_len: usize,
    /// Lazy heap spillover only when total hint string bytes exceed `256`.
    pub(crate) str_overflow: Option<Vec<u8>>,
    /// `(start, len)` span for `Sec-CH-UA`.
    pub(crate) ua: Option<(usize, usize)>,
    /// Parsed `Sec-CH-UA-Mobile` boolean.
    pub(crate) mobile: Option<bool>,
    /// `(start, len)` span for `Sec-CH-UA-Platform`.
    pub(crate) platform: Option<(usize, usize)>,
    /// `(start, len)` span for `Sec-CH-UA-Platform-Version`.
    pub(crate) platform_version: Option<(usize, usize)>,
    /// `(start, len)` span for `Sec-CH-UA-Arch`.
    pub(crate) arch: Option<(usize, usize)>,
    /// `(start, len)` span for `Sec-CH-UA-Bitness`.
    pub(crate) bitness: Option<(usize, usize)>,
    /// `(start, len)` span for `Sec-CH-UA-Model`.
    pub(crate) model: Option<(usize, usize)>,
    /// `(start, len)` span for `Sec-CH-UA-Full-Version-List`.
    pub(crate) full_version_list: Option<(usize, usize)>,
    /// Parsed `Sec-CH-Prefers-Color-Scheme`.
    pub(crate) prefers_color_scheme: Option<ColorSchemePreference>,
    /// Parsed `Sec-CH-Prefers-Reduced-Motion`.
    pub(crate) prefers_reduced_motion: Option<ReducedMotionPreference>,
    /// Parsed `DPR`.
    pub(crate) dpr: Option<f32>,
    /// Parsed `Width`.
    pub(crate) width: Option<u32>,
    /// Parsed `Viewport-Width`.
    pub(crate) viewport_width: Option<u32>,
    /// Parsed `Device-Memory`.
    pub(crate) device_memory_gb: Option<f32>,
    /// Parsed `Save-Data`.
    pub(crate) save_data: bool,
    /// Parsed `RTT`.
    pub(crate) rtt_ms: Option<u32>,
    /// Parsed `Downlink`.
    pub(crate) downlink_mbps: Option<f32>,
    /// Parsed `ECT`.
    pub(crate) ect: Option<EffectiveConnectionType>,
    /// Total recognized hints parsed in this pass.
    pub(crate) hint_count: usize,
}

/// Precompiled frozen response-header bundle for either the default policy or a path rule.
pub(crate) struct CompiledHintPolicy {
    /// When `true`, skips all Client Hints response header and `Vary` mutations.
    pub(crate) bypass: bool,
    /// Pre-joined frozen `Accept-CH` header value, or `None` when empty.
    pub(crate) accept_ch_header: Option<Box<str>>,
    /// Pre-joined frozen `Critical-CH` header value, or `None` when empty.
    pub(crate) critical_ch_header: Option<Box<str>>,
    /// Pre-formatted frozen `Accept-CH-Lifetime` decimal seconds, or `None` when disabled.
    pub(crate) lifetime_header: Option<Box<str>>,
    /// Pre-joined frozen `Vary` value used directly when the response has no existing `Vary`.
    pub(crate) vary_joined: Option<Box<str>>,
    /// Deduplicated individual `Vary` tokens scanned during incremental merge.
    pub(crate) vary_tokens: Box<[Box<str>]>,
}

/// Compiled segment-bounded prefix path override rule sorted longest-prefix first.
pub(crate) struct CompiledPathRule {
    /// Normalized path prefix starting with `'/'`.
    pub(crate) prefix: Box<str>,
    /// Precompiled response-header policy for matching paths.
    pub(crate) policy: CompiledHintPolicy,
}

/// Immutable compiled state backing [`ClientHintsEngine`].
pub(crate) struct ClientHintsEngineInner {
    /// Default precompiled response-header policy.
    pub(crate) default_policy: CompiledHintPolicy,
    /// Longest-prefix-first compiled path override rules.
    pub(crate) path_rules: Box<[CompiledPathRule]>,
    /// 256-bit second-byte prefilter mask for `path_rules` (`prefix[1]` after leading `'/'`).
    pub(crate) path_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_rules`.
    pub(crate) path_rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// Whether response `Vary` merging is enabled.
    pub(crate) merge_vary: bool,
    /// Whether RFC 8942 §3.1 HTTPS-only guard is enabled.
    pub(crate) only_on_https: bool,
    /// Whether proxy scheme headers are trusted for HTTPS detection.
    pub(crate) trust_forwarded_proto: bool,
    /// Whether existing response `Accept-CH` headers suppress injection.
    pub(crate) skip_if_present: bool,
    /// Whether incoming client hint headers are parsed on requests.
    pub(crate) parse_request_hints: bool,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[ClientHintsTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled, immutable, zero-allocation RFC 8942 HTTP Client Hints engine.
#[derive(Clone)]
pub struct ClientHintsEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<ClientHintsEngineInner>,
}

/// Process-wide singleton facade for installing and inspecting [`ClientHintsEngine`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientHintsPlugin;

/// Opt-in request middleware parsing incoming RFC 8942 Client Hints into [`ClientHintsSnapshot`] (`priority = -67`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-67)]
pub struct ClientHintsRequestHook;

/// Opt-in response middleware injecting frozen `Accept-CH`/`Critical-CH`/`Accept-CH-Lifetime` and deduplicated `Vary` headers (`priority = -45`).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-45)]
pub struct ClientHintsResponseHook;
