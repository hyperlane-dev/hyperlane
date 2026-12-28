use super::*;

/// Stack-allocated cryptographic CSP nonce (`24`, `32`, or `44` ASCII Base64URL bytes; zero heap allocations).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentSecurityNonce {
    /// Inline fixed-capacity ASCII Base64URL byte array.
    pub(crate) bytes: [u8; MAX_NONCE_B64_LEN],
    /// Active encoded byte length (`24`, `32`, or `44`).
    pub(crate) len: u8,
}

/// Segment-bounded path-prefix override rule customizing CSP nonce mode and HTML rewriting behavior.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct NoncePathRule {
    /// Segment-bounded path prefix starting with `/` (for example `"/app"`, `"/admin"`).
    pub(crate) path_prefix: String,
    /// Optional enforcement mode override for matching paths.
    #[get(type(copy))]
    pub(crate) mode: Option<NoncePolicyMode>,
    /// Optional override enabling or disabling HTML placeholder replacement on matching paths.
    #[get(type(copy))]
    pub(crate) rewrite_html: Option<bool>,
    /// Optional override enabling or disabling automatic `<script>` tag nonce injection on matching paths.
    #[get(type(copy))]
    pub(crate) inject_script_tags: Option<bool>,
    /// Optional override enabling or disabling automatic `<style>` tag nonce injection on matching paths.
    #[get(type(copy))]
    pub(crate) inject_style_tags: Option<bool>,
    /// When `true`, skips nonce generation, CSP header emission, and HTML rewriting on matching paths.
    #[get(type(copy))]
    pub(crate) skip: bool,
}

/// Declarative enterprise configuration compiled into an immutable [`ContentSecurityNonceEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ContentSecurityNonceConfig {
    /// Global enable toggle; when `false`, hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Enforcement mode (`Enforce`, `ReportOnly`, or `MonitorOnly`).
    #[get(type(copy))]
    pub(crate) mode: NoncePolicyMode,
    /// Cryptographic entropy size for generated nonces (`Bits128`, `Bits192`, or `Bits256`).
    #[get(type(copy))]
    pub(crate) nonce_size: NonceSize,
    /// Whether to append `'strict-dynamic'` to `script-src`.
    #[get(type(copy))]
    pub(crate) strict_dynamic: bool,
    /// Whether to inject `'nonce-<value>'` into `script-src`.
    #[get(type(copy))]
    pub(crate) nonce_in_script_src: bool,
    /// Whether to inject `'nonce-<value>'` into `style-src`.
    #[get(type(copy))]
    pub(crate) nonce_in_style_src: bool,
    /// Optional `default-src` directive value (for example `"'self'"` or `"'none'"`).
    pub(crate) default_src: Option<String>,
    /// Optional extra sources appended to `script-src` alongside `'nonce-...'`.
    pub(crate) script_src_extra: Option<String>,
    /// Optional extra sources appended to `style-src` alongside `'nonce-...'`.
    pub(crate) style_src_extra: Option<String>,
    /// Optional `base-uri` directive value (for example `"'self'"` or `"'none'"`).
    pub(crate) base_uri: Option<String>,
    /// Optional `object-src` directive value (for example `"'none'"`).
    pub(crate) object_src: Option<String>,
    /// Optional `frame-ancestors` directive value (for example `"'none'"`).
    pub(crate) frame_ancestors: Option<String>,
    /// Optional `img-src` directive value.
    pub(crate) img_src: Option<String>,
    /// Optional `font-src` directive value.
    pub(crate) font_src: Option<String>,
    /// Optional `connect-src` directive value.
    pub(crate) connect_src: Option<String>,
    /// Whether to append the `upgrade-insecure-requests` directive.
    #[get(type(copy))]
    pub(crate) upgrade_insecure_requests: bool,
    /// Additional custom `(directive_name, directive_value)` pairs appended to the CSP header.
    pub(crate) extra_directives: Vec<(String, String)>,
    /// Optional W3C Reporting API `report-to` endpoint group token.
    pub(crate) report_to_group: Option<String>,
    /// Optional collector URL paired with `report_to_group` to emit `Reporting-Endpoints`.
    pub(crate) report_to_url: Option<String>,
    /// Optional legacy `report-uri` collector URL.
    pub(crate) report_uri: Option<String>,
    /// Whether to replace `html_placeholder` occurrences inside HTML response bodies.
    #[get(type(copy))]
    pub(crate) rewrite_html_placeholders: bool,
    /// HTML placeholder token replaced by the per-request nonce (default `"{{CSP_NONCE}}"`).
    pub(crate) html_placeholder: String,
    /// Whether to automatically stamp `nonce="..."` onto `<script>` tags lacking a `nonce` attribute.
    #[get(type(copy))]
    pub(crate) inject_script_tags: bool,
    /// Whether to automatically stamp `nonce="..."` onto `<style>` tags lacking a `nonce` attribute.
    #[get(type(copy))]
    pub(crate) inject_style_tags: bool,
    /// When `true`, only stamps CSP headers on responses carrying `Content-Type: text/html` (or XHTML).
    #[get(type(copy))]
    pub(crate) html_only_header: bool,
    /// When `true`, preserves an existing target CSP header already set on the response.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Maximum HTML response body length in bytes eligible for streaming rewrite.
    #[get(type(copy))]
    pub(crate) max_html_body_bytes: usize,
    /// Whether to stamp a diagnostic response header reporting [`ContentSecurityNonceAction`].
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Diagnostic response header name (default `"x-csp-nonce-action"`).
    pub(crate) diagnostic_header: String,
    /// Segment-bounded path-prefix override rules (longest matching prefix wins).
    pub(crate) path_rules: Vec<NoncePathRule>,
    /// Exact request paths excluded from nonce generation and CSP stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes excluded from nonce generation and CSP stamping.
    pub(crate) excluded_prefixes: Vec<String>,
}

/// Per-request CSP nonce evaluation summary stashed in [`Context`] under [`CONTENT_SECURITY_NONCE_SUMMARY_ATTR`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ContentSecurityNonceSummary {
    /// Final action taken during the response phase.
    #[get(type(copy))]
    pub(crate) action: ContentSecurityNonceAction,
    /// Byte length of the generated nonce (`0` when skipped, otherwise `24`, `32`, or `44`).
    #[get(type(copy))]
    pub(crate) nonce_len: u8,
    /// Whether a CSP (`Content-Security-Policy` or `-Report-Only`) header was emitted.
    #[get(type(copy))]
    pub(crate) header_applied: bool,
    /// Whether the HTML response body was mutated by placeholder replacement or tag auto-stamping.
    #[get(type(copy))]
    pub(crate) html_rewritten: bool,
    /// Total placeholder occurrences replaced in the HTML response body.
    #[get(type(copy))]
    pub(crate) placeholders_replaced: u32,
    /// Total `<script>` / `<style>` tags stamped with `nonce="..."` in the HTML response body.
    #[get(type(copy))]
    pub(crate) tags_stamped: u32,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ContentSecurityNonceEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ContentSecurityNonceMetricsSnapshot {
    /// Total requests inspected by the request middleware phase.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total cryptographic per-request nonces generated.
    #[get(type(copy))]
    pub(crate) nonces_generated: u64,
    /// Total enforced `Content-Security-Policy` headers applied.
    #[get(type(copy))]
    pub(crate) headers_applied: u64,
    /// Total `Content-Security-Policy-Report-Only` headers applied.
    #[get(type(copy))]
    pub(crate) report_only_applied: u64,
    /// Total HTML response bodies rewritten in streaming passes.
    #[get(type(copy))]
    pub(crate) html_bodies_rewritten: u64,
    /// Total HTML placeholder tokens replaced across all responses.
    #[get(type(copy))]
    pub(crate) placeholders_replaced: u64,
    /// Total `<script>` / `<style>` tags stamped with `nonce="..."` across all responses.
    #[get(type(copy))]
    pub(crate) tags_stamped: u64,
    /// Total requests or responses skipped due to exclusions, route skips, or filters.
    #[get(type(copy))]
    pub(crate) skipped: u64,
    /// Total HTML responses whose body rewrite was bypassed due to `max_html_body_bytes`.
    #[get(type(copy))]
    pub(crate) bypassed_size_cap: u64,
    /// Total responses observed in `MonitorOnly` mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
}

/// Thread-local ChaCha20 CSPRNG hardened with SplitMix64 seed mixing and automatic counter rekeying.
pub(crate) struct ChaChaNonceRng {
    /// 256-bit ChaCha20 secret key words.
    pub(crate) key: [u32; 8],
    /// 96-bit ChaCha20 nonce words.
    pub(crate) nonce: [u32; 3],
    /// Monotonic 32-bit ChaCha20 block counter.
    pub(crate) counter: u32,
    /// Cached 64-byte ChaCha20 keystream block.
    pub(crate) buffer: [u8; CHACHA_BLOCK_BYTES],
    /// Next unread byte offset within `buffer`.
    pub(crate) offset: usize,
}

/// Pre-frozen CSP policy template split around dynamic `'nonce-...'` insertion points.
pub(crate) struct CompiledCspTemplate {
    /// Frozen static byte segments interleaved with the active per-request nonce.
    pub(crate) segments: Box<[Box<[u8]>]>,
    /// Total static byte count summed across `segments`.
    pub(crate) static_bytes: usize,
    /// Number of dynamic nonce splice slots (`segments.len() - 1`).
    pub(crate) nonce_slots: usize,
}

/// Precompiled segment-bounded path-prefix override rule sorted longest-first.
pub(crate) struct CompiledPathRule {
    /// Normalized segment-bounded path prefix.
    pub(crate) prefix: Box<str>,
    /// Optional mode override.
    pub(crate) mode: Option<NoncePolicyMode>,
    /// Optional HTML placeholder rewrite override.
    pub(crate) rewrite_html: Option<bool>,
    /// Optional `<script>` tag injection override.
    pub(crate) inject_script_tags: Option<bool>,
    /// Optional `<style>` tag injection override.
    pub(crate) inject_style_tags: Option<bool>,
    /// Whether matching paths skip all processing.
    pub(crate) skip: bool,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct NonceTelemetryStripe {
    /// Total inspected requests.
    pub(crate) total_requests: AtomicU64,
    /// Total nonces generated.
    pub(crate) nonces_generated: AtomicU64,
    /// Enforced CSP headers emitted.
    pub(crate) headers_applied: AtomicU64,
    /// Report-only CSP headers emitted.
    pub(crate) report_only_applied: AtomicU64,
    /// HTML bodies rewritten.
    pub(crate) html_bodies_rewritten: AtomicU64,
    /// HTML placeholders replaced.
    pub(crate) placeholders_replaced: AtomicU64,
    /// HTML tags stamped with `nonce="..."`.
    pub(crate) tags_stamped: AtomicU64,
    /// Skipped requests or responses.
    pub(crate) skipped: AtomicU64,
    /// HTML rewrites bypassed by size cap.
    pub(crate) bypassed_size_cap: AtomicU64,
    /// Monitor-only responses observed.
    pub(crate) monitored: AtomicU64,
}

/// Shared immutable compiled state backing [`ContentSecurityNonceEngine`].
pub(crate) struct ContentSecurityNonceEngineInner {
    /// Global enable flag.
    pub(crate) enabled: bool,
    /// Default enforcement mode.
    pub(crate) mode: NoncePolicyMode,
    /// Configured cryptographic nonce size.
    pub(crate) nonce_size: NonceSize,
    /// Pre-frozen CSP policy segment template.
    pub(crate) template: CompiledCspTemplate,
    /// Optional pre-formatted `Reporting-Endpoints` header value (`group="url"`).
    pub(crate) reporting_endpoints_header: Option<Box<str>>,
    /// Whether placeholder replacement is enabled by default.
    pub(crate) rewrite_html_placeholders: bool,
    /// Frozen HTML placeholder byte pattern.
    pub(crate) html_placeholder: Box<[u8]>,
    /// Whether automatic `<script>` tag nonce injection is enabled by default.
    pub(crate) inject_script_tags: bool,
    /// Whether automatic `<style>` tag nonce injection is enabled by default.
    pub(crate) inject_style_tags: bool,
    /// Whether CSP headers are restricted to HTML/XHTML responses.
    pub(crate) html_only_header: bool,
    /// Whether pre-existing target CSP headers are preserved untouched.
    pub(crate) skip_if_present: bool,
    /// Maximum HTML response body size eligible for rewrite.
    pub(crate) max_html_body_bytes: usize,
    /// Whether diagnostic response headers are emitted.
    pub(crate) emit_diagnostic_header: bool,
    /// Lowercased diagnostic response header name.
    pub(crate) diagnostic_header: Box<str>,
    /// Compiled segment-bounded path rules sorted longest-first.
    pub(crate) path_rules: Box<[CompiledPathRule]>,
    /// 256-bit mixed prefilter mask over non-root `path_rules`.
    pub(crate) rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_rules`.
    pub(crate) rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` entry.
    pub(crate) rule_has_root: bool,
    /// Whether any exact or prefix exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// Compact linear table of exact excluded paths.
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// Overflow hash set of exact excluded paths.
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit mixed prefilter mask over non-root exact excluded paths.
    pub(crate) excluded_exact_mask: [u64; 4],
    /// 64-bit saturating length mask over exact excluded paths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Minimum normalized length across non-root exact excluded paths.
    pub(crate) excluded_exact_min_len: usize,
    /// Maximum normalized length across exact excluded paths.
    pub(crate) excluded_exact_max_len: usize,
    /// Whether `"/"` is an exact excluded path.
    pub(crate) excluded_exact_has_root: bool,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit mixed prefilter mask over non-root excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root excluded prefixes.
    pub(crate) excluded_prefix_min_len: usize,
    /// Whether `"/"` is an excluded prefix.
    pub(crate) excluded_prefix_has_root: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[NonceTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled zero-overhead CSP nonce engine.
#[derive(Clone)]
pub struct ContentSecurityNonceEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ContentSecurityNonceEngineInner>,
}

/// Zero-sized namespace exposing [`ContentSecurityNoncePlugin`] lifecycle, context lookup, and telemetry APIs.
pub struct ContentSecurityNoncePlugin;

/// Auto-registered request middleware (`order = -180`) generating per-request cryptographic CSP nonces.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-180)]
pub struct ContentSecurityNonceRequestHook;

/// Auto-registered response middleware (`order = -88`) stamping CSP headers and rewriting HTML response bodies.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-88)]
pub struct ContentSecurityNonceResponseHook;
