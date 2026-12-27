use super::*;

/// Route-scoped proactive content negotiation profile specifying server-offered variants.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct NegotiationProfile {
    /// Exact or segment-bounded prefix route path starting with `/`.
    pub(crate) path: String,
    /// Server-ordered offered media types (for example `["application/json", "text/html"]`).
    pub(crate) media_types: Vec<String>,
    /// Server-ordered offered BCP-47 language tags (for example `["en-US", "en", "zh-CN"]`).
    pub(crate) languages: Vec<String>,
    /// Server-ordered offered content codings (for example `["br", "gzip", "identity"]`).
    pub(crate) encodings: Vec<String>,
    /// Server-ordered offered character sets (for example `["utf-8"]`).
    pub(crate) charsets: Vec<String>,
    /// Bitmask of HTTP methods scoped by this profile (defaults to [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// Whether [`ContentNegotiationResponseHook`] merges `Vary` headers (default `true`).
    #[get(type(copy))]
    pub(crate) inject_vary: bool,
    /// Whether [`ContentNegotiationResponseHook`] sets `Content-Type` when absent (default `false`).
    #[get(type(copy))]
    pub(crate) set_content_type: bool,
    /// Whether [`ContentNegotiationResponseHook`] sets `Content-Language` when absent (default `false`).
    #[get(type(copy))]
    pub(crate) set_content_language: bool,
}

/// Top-level configuration for [`ContentNegotiationEngine`] and [`ContentNegotiationPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ContentNegotiationConfig {
    /// Mode governing unnegotiable request handling (`Enforce`, `FallbackDefault`, or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: NegotiationMode,
    /// Exact-path route negotiation profiles (`O(1)` hash lookup).
    pub(crate) exact_profiles: Vec<NegotiationProfile>,
    /// Segment-bounded prefix route negotiation profiles (longest-prefix trie lookup).
    pub(crate) prefix_profiles: Vec<NegotiationProfile>,
    /// Optional fallback profile evaluated when no exact or prefix profile matches.
    pub(crate) default_profile: Option<NegotiationProfile>,
    /// Maximum comma-separated tokens parsed per negotiation header.
    #[get(type(copy))]
    pub(crate) max_header_tokens: usize,
    /// Maximum header byte length accepted per negotiation header.
    #[get(type(copy))]
    pub(crate) max_header_bytes: usize,
    /// Response body returned with HTTP `406 Not Acceptable`.
    pub(crate) reject_body: String,
    /// `Content-Type` returned with HTTP `406 Not Acceptable`.
    pub(crate) reject_content_type: String,
}

/// Negotiated representation variants stored in [`Context`] for downstream handlers.
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct NegotiationResult {
    /// Selected media type from the profile's offered `media_types`, if negotiated.
    pub(crate) media_type: Option<String>,
    /// Fixed-point quality score (`0..=1000`) for `media_type`.
    #[get(type(copy))]
    pub(crate) media_quality: u16,
    /// Selected BCP-47 language tag from the profile's offered `languages`, if negotiated.
    pub(crate) language: Option<String>,
    /// Fixed-point quality score (`0..=1000`) for `language`.
    #[get(type(copy))]
    pub(crate) language_quality: u16,
    /// Selected content coding from the profile's offered `encodings`, if negotiated.
    pub(crate) encoding: Option<String>,
    /// Fixed-point quality score (`0..=1000`) for `encoding`.
    #[get(type(copy))]
    pub(crate) encoding_quality: u16,
    /// Selected charset from the profile's offered `charsets`, if negotiated.
    pub(crate) charset: Option<String>,
    /// Fixed-point quality score (`0..=1000`) for `charset`.
    #[get(type(copy))]
    pub(crate) charset_quality: u16,
    /// Bitmask of negotiated headers contributing to `Vary`.
    #[get(type(copy))]
    pub(crate) vary_mask: u8,
    /// Whether any dimension fell back to its default offer under `FallbackDefault` mode.
    #[get(type(copy))]
    pub(crate) used_fallback: bool,
    /// Pre-formatted `Vary` header value for the matched profile, if `inject_vary` is enabled.
    pub(crate) vary_header: Option<String>,
    /// Whether the response hook should set `Content-Type` when absent.
    #[get(type(copy))]
    pub(crate) set_content_type: bool,
    /// Whether the response hook should set `Content-Language` when absent.
    #[get(type(copy))]
    pub(crate) set_content_language: bool,
}

/// Immutable telemetry snapshot reported by [`ContentNegotiationEngine::metrics`] and [`ContentNegotiationPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ContentNegotiationMetricsSnapshot {
    /// Total requests inspected by the engine.
    #[get(type(copy))]
    pub(crate) requests_total: u64,
    /// Total requests successfully negotiated across all active profile dimensions.
    #[get(type(copy))]
    pub(crate) matched_total: u64,
    /// Total requests served via default offer fallback under `FallbackDefault` mode.
    #[get(type(copy))]
    pub(crate) fallback_total: u64,
    /// Total requests rejected with HTTP `406 Not Acceptable` (or flagged in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) rejected_406_total: u64,
    /// Total requests bypassed due to unmatched route or HTTP method scope.
    #[get(type(copy))]
    pub(crate) bypassed_total: u64,
    /// Total requests carrying an oversized or syntactically malformed negotiation header.
    #[get(type(copy))]
    pub(crate) invalid_header_total: u64,
    /// Total responses enriched with merged `Vary` (or representation) headers.
    #[get(type(copy))]
    pub(crate) vary_injected_total: u64,
}

/// Borrowed per-dimension negotiation draft stored into a keep-alive [`NegotiationResult`] slot.
#[derive(Clone, Copy)]
pub(crate) struct NegotiationDraft<'a> {
    /// Selected media type slice, if negotiated.
    pub(crate) media_type: Option<&'a str>,
    /// Selected media quality score (`0..=1000`).
    pub(crate) media_quality: u16,
    /// Selected BCP-47 language slice, if negotiated.
    pub(crate) language: Option<&'a str>,
    /// Selected language quality score (`0..=1000`).
    pub(crate) language_quality: u16,
    /// Selected encoding token slice, if negotiated.
    pub(crate) encoding: Option<&'a str>,
    /// Selected encoding quality score (`0..=1000`).
    pub(crate) encoding_quality: u16,
    /// Selected charset token slice, if negotiated.
    pub(crate) charset: Option<&'a str>,
    /// Selected charset quality score (`0..=1000`).
    pub(crate) charset_quality: u16,
    /// Whether fallback default was used.
    pub(crate) used_fallback: bool,
}

/// Borrowed negotiation headers extracted in a single linear pass on small header maps.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedNegHeaders<'a> {
    /// Borrowed last `Accept` header value, if present.
    pub(crate) accept: Option<&'a str>,
    /// Borrowed last `Accept-Language` header value, if present.
    pub(crate) accept_language: Option<&'a str>,
    /// Borrowed last `Accept-Encoding` header value, if present.
    pub(crate) accept_encoding: Option<&'a str>,
    /// Borrowed last `Accept-Charset` header value, if present.
    pub(crate) accept_charset: Option<&'a str>,
}

/// Pre-parsed offered media type split into lowercase `type` and `subtype`.
pub(crate) struct CompiledMediaOffer {
    /// Canonical normalized offer string returned to handlers.
    pub(crate) canonical: String,
    /// Lowercase media type prefix before `/`.
    pub(crate) kind: String,
    /// Lowercase media subtype after `/`.
    pub(crate) subtype: String,
    /// Precomputed byte offset of `/` inside `canonical`.
    pub(crate) slash_pos: usize,
}

/// Pre-parsed offered token normalized to lowercase ASCII for fast matching.
pub(crate) struct CompiledTokenOffer {
    /// Canonical original offer string returned to handlers.
    pub(crate) canonical: String,
    /// Lowercase ASCII representation used for zero-allocation comparison.
    pub(crate) lower: String,
    /// Precomputed BCP-47 subtag count (`1 + count('-')`, capped at `120`) for specificity scoring.
    pub(crate) subtag_count: u8,
}

/// Pre-compiled route negotiation profile with frozen HTTP/1.1 `406` wire bytes.
pub(crate) struct CompiledProfile {
    /// Pre-parsed media type offers in server preference order.
    pub(crate) media_types: Vec<CompiledMediaOffer>,
    /// Pre-parsed BCP-47 language offers in server preference order.
    pub(crate) languages: Vec<CompiledTokenOffer>,
    /// Pre-parsed content coding offers in server preference order.
    pub(crate) encodings: Vec<CompiledTokenOffer>,
    /// Precomputed offer index of `"identity"` inside `encodings`, if present.
    pub(crate) identity_offer_idx: Option<usize>,
    /// Pre-parsed charset offers in server preference order.
    pub(crate) charsets: Vec<CompiledTokenOffer>,
    /// Allowed HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// Bitmask of configured dimensions (`VARY_BIT_*`).
    pub(crate) vary_mask: u8,
    /// Pre-computed `Vary` header value when `inject_vary` is enabled.
    pub(crate) vary_header: Option<String>,
    /// Whether response hook sets `Content-Type` if absent.
    pub(crate) set_content_type: bool,
    /// Whether response hook sets `Content-Language` if absent.
    pub(crate) set_content_language: bool,
    /// Pre-serialized frozen HTTP/1.1 `406 Not Acceptable` response wire bytes (with body).
    pub(crate) wire_406_full: Arc<[u8]>,
    /// Pre-serialized frozen HTTP/1.1 `406 Not Acceptable` wire bytes for `HEAD` (no body).
    pub(crate) wire_406_head: Arc<[u8]>,
    /// Pre-allocated [`NegotiationResult`] `Arc` when every configured dimension matches offer `[0]` at `q = 1000`.
    pub(crate) default_matched_arc: ArcAnySendSync,
    /// Pre-allocated per-offer `Arc` results when only one dimension is configured (`q = 1000`).
    pub(crate) single_dim_arcs: Option<Box<[ArcAnySendSync]>>,
    /// Pre-allocated `(media_idx * encodings.len() + enc_idx)` `Arc` matrix for media+encoding profiles (`q = 1000`).
    pub(crate) dual_media_enc_arcs: Option<Box<[ArcAnySendSync]>>,
}

/// Segment-bounded prefix trie node mapping path segments to compiled profile indices.
#[derive(Default)]
pub(crate) struct PrefixTrieNode {
    /// Compiled profile index when a prefix profile ends at this segment.
    pub(crate) profile_idx: Option<usize>,
    /// Flat child transitions used when `children.len() <= PREFIX_SMALL_CHILDREN_MAX`.
    pub(crate) small_children: Vec<(Box<str>, usize)>,
    /// Child segment transitions for wide trie nodes.
    pub(crate) children: HashMapXxHash3_64<String, usize>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across workers.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct NegotiationTelemetryStripe {
    /// Total inspected requests.
    pub(crate) requests_total: AtomicU64,
    /// Matched requests.
    pub(crate) matched_total: AtomicU64,
    /// Fallback requests.
    pub(crate) fallback_total: AtomicU64,
    /// Rejected `406` requests (or monitor-mode mismatches).
    pub(crate) rejected_406_total: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed_total: AtomicU64,
    /// Requests with invalid or oversized negotiation headers.
    pub(crate) invalid_header_total: AtomicU64,
    /// Responses enriched with `Vary` headers.
    pub(crate) vary_injected_total: AtomicU64,
}

/// Shared immutable state backing [`ContentNegotiationEngine`].
pub(crate) struct ContentNegotiationEngineInner {
    /// Active negotiation mode.
    pub(crate) mode: NegotiationMode,
    /// Compiled profile table.
    pub(crate) profiles: Vec<CompiledProfile>,
    /// Whether any exact-path profile is configured.
    pub(crate) has_exact: bool,
    /// 256-bit first-byte prefilter mask over byte 1 of exact route paths.
    pub(crate) exact_first_mask: [u64; 4],
    /// Minimum byte length among exact route paths.
    pub(crate) min_exact_len: usize,
    /// Maximum byte length among exact route paths.
    pub(crate) max_exact_len: usize,
    /// Flat linear exact-path table when `exact_count <= EXACT_SMALL_MAX`.
    pub(crate) exact_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` exact-path lookup mapping normalized path -> profile index when count exceeds [`EXACT_SMALL_MAX`].
    pub(crate) exact_map: HashMapXxHash3_64<String, usize>,
    /// Flat segment-bounded prefix trie arena (index 0 is root).
    pub(crate) prefix_nodes: Vec<PrefixTrieNode>,
    /// Whether any prefix profile exists.
    pub(crate) has_prefixes: bool,
    /// Optional fallback profile index when no exact or prefix profile matches.
    pub(crate) default_profile_idx: Option<usize>,
    /// Maximum comma-separated tokens parsed per header.
    pub(crate) max_header_tokens: usize,
    /// Maximum header byte length accepted per header.
    pub(crate) max_header_bytes: usize,
    /// Body used for HTTP/2 and HTTP/3 structured `406` responses.
    pub(crate) reject_body: Vec<u8>,
    /// `Content-Type` used for HTTP/2 and HTTP/3 structured `406` responses.
    pub(crate) reject_content_type: String,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[NegotiationTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled zero-allocation RFC 9110 proactive content negotiation engine.
#[derive(Clone)]
pub struct ContentNegotiationEngine {
    /// Shared immutable compiled profiles, route matcher, and striped telemetry.
    pub(crate) inner: Arc<ContentNegotiationEngineInner>,
}

/// Zero-sized namespace exposing [`ContentNegotiationPlugin`] initialization, context access, and telemetry APIs.
pub struct ContentNegotiationPlugin;

/// Auto-registered request middleware (`order = -73`) evaluating RFC 9110 content negotiation.
#[request_middleware(-73)]
pub struct ContentNegotiationRequestHook {
    /// Pre-serialized frozen HTTP/1.1 `406` bytes deferred to async `handle` when `Enforce` rejects.
    pub(crate) reject_wire: Option<Arc<[u8]>>,
}

/// Auto-registered response middleware (`order = -57`) merging `Vary` and optional representation headers.
#[response_middleware(-57)]
pub struct ContentNegotiationResponseHook;
