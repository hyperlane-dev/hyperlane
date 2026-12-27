use super::*;

/// Named HTTPS destination advertised in the W3C Reporting API v1 `Reporting-Endpoints` response header.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ReportingEndpoint {
    /// RFC 8941 Structured Field key name (for example `"default"`, `"csp-endpoint"`, `"nel-endpoint"`).
    pub(crate) name: String,
    /// Secure `https://` collector destination URL without CRLF, quotes, backslashes, or whitespace.
    pub(crate) url: String,
}

/// Typed W3C Network Error Logging (`NEL`) policy precompiled into a frozen JSON response header.
#[derive(Clone, Data, Debug, PartialEq)]
pub struct NelConfig {
    /// Target reporting endpoint group name (must match a configured `Reporting-Endpoints` key unless `max_age == 0`).
    pub(crate) report_to: String,
    /// Policy lifetime in seconds (`0` clears an existing browser NEL policy).
    #[get(type(copy))]
    pub(crate) max_age: u64,
    /// Applies the NEL policy to all subdomains of the origin when `true`.
    #[get(type(copy))]
    pub(crate) include_subdomains: bool,
    /// Fraction of successful network requests sampled for reporting (`0.0..=1.0`).
    #[get(type(copy))]
    pub(crate) success_fraction: f64,
    /// Fraction of failed network requests sampled for reporting (`0.0..=1.0`, default `1.0`).
    #[get(type(copy))]
    pub(crate) failure_fraction: f64,
    /// Optional request header names whose values the browser may include in NEL reports.
    pub(crate) request_headers: Vec<String>,
    /// Optional response header names whose values the browser may include in NEL reports.
    pub(crate) response_headers: Vec<String>,
}

/// Longest-prefix segment-bounded path override rule for `Reporting-Endpoints` and `NEL` headers.
#[derive(Clone, Data, Debug, PartialEq)]
pub struct ReportingPathRule {
    /// Segment-bounded path prefix starting with `'/'` (for example `"/checkout"` or `"/api/v1"`).
    pub(crate) path_prefix: String,
    /// Override reporting endpoints emitted in `Reporting-Endpoints` for matching paths.
    pub(crate) endpoints: Vec<ReportingEndpoint>,
    /// Optional override `NEL` policy emitted for matching paths.
    #[get(type(clone))]
    pub(crate) nel: Option<NelConfig>,
    /// Suppresses all `Reporting-Endpoints` and `NEL` header mutations on matching paths when `true`.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Top-level configuration compiled into an immutable [`ReportingApiEngine`].
#[derive(Clone, Data, Debug, PartialEq)]
pub struct ReportingApiConfig {
    /// Default reporting endpoints emitted in the `Reporting-Endpoints` response header.
    pub(crate) endpoints: Vec<ReportingEndpoint>,
    /// Optional default `NEL` policy emitted in the `NEL` response header.
    #[get(type(clone))]
    pub(crate) nel: Option<NelConfig>,
    /// Optional built-in collector endpoint path accepting `POST` report batches (for example `Some("/_reports")`).
    #[get(type(clone))]
    pub(crate) ingest_path: Option<String>,
    /// Hard maximum request body size in bytes accepted by the built-in report collector (`413` if exceeded).
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Bounded ring-buffer capacity of recent [`BrowserReport`] summaries retained in memory (`0` disables storage).
    #[get(type(copy))]
    pub(crate) max_stored_reports: usize,
    /// Enforces secure-context HTTPS requirement before injecting `Reporting-Endpoints` and `NEL` headers.
    #[get(type(copy))]
    pub(crate) only_on_https: bool,
    /// Trusts `X-Forwarded-Proto`, RFC 7239 `Forwarded`, `Front-End-Https`, and `X-Url-Scheme` for HTTPS detection.
    #[get(type(copy))]
    pub(crate) trust_forwarded_proto: bool,
    /// Preserves existing route-supplied `Reporting-Endpoints` or `NEL` headers instead of overwriting them.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Segment-bounded path override rules evaluated longest-prefix first.
    pub(crate) path_rules: Vec<ReportingPathRule>,
}

/// Compact summary of one browser security, policy, or NEL violation report ingested by [`ReportingApiEngine`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct BrowserReport {
    /// Age of the report in milliseconds as reported by the browser (`0` for legacy CSP reports).
    #[get(type(copy))]
    pub(crate) age_ms: u64,
    /// Raw browser report `type` string (for example `"csp-violation"` or `"network-error"`).
    pub(crate) report_type: String,
    /// Strongly typed report classification derived from `report_type`.
    pub(crate) kind: BrowserReportKind,
    /// Document or resource URL associated with the report.
    pub(crate) url: String,
    /// Optional `User-Agent` string reported by the browser.
    #[get(type(clone))]
    pub(crate) user_agent: Option<String>,
    /// Compact bounded JSON serialization of the report `body` object.
    pub(crate) body_summary: String,
    /// UNIX epoch timestamp in milliseconds when the collector ingested this report.
    #[get(type(copy))]
    pub(crate) received_at_unix_ms: u64,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ReportingApiMetricsSnapshot {
    /// Total requests inspected by [`ReportingApiEngine::evaluate_request_sync`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total individual browser reports successfully ingested across all batches.
    #[get(type(copy))]
    pub(crate) reports_ingested: u64,
    /// Total collector requests rejected with `413 Payload Too Large`.
    #[get(type(copy))]
    pub(crate) reports_rejected_size: u64,
    /// Total collector requests rejected with `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) reports_rejected_type: u64,
    /// Total collector requests rejected with `400 Bad Request` due to invalid JSON or empty payloads.
    #[get(type(copy))]
    pub(crate) reports_rejected_parse: u64,
    /// Total responses where `Reporting-Endpoints` was injected.
    #[get(type(copy))]
    pub(crate) endpoints_injected: u64,
    /// Total responses where `NEL` was injected.
    #[get(type(copy))]
    pub(crate) nel_injected: u64,
    /// Total responses skipped because `only_on_https` was enabled on a non-HTTPS request.
    #[get(type(copy))]
    pub(crate) skipped_insecure: u64,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ReportingApiTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total browser reports ingested.
    pub(crate) reports_ingested: AtomicU64,
    /// Total collector rejections due to body size (`413`).
    pub(crate) reports_rejected_size: AtomicU64,
    /// Total collector rejections due to media type (`415`).
    pub(crate) reports_rejected_type: AtomicU64,
    /// Total collector rejections due to malformed payload (`400`).
    pub(crate) reports_rejected_parse: AtomicU64,
    /// Total `Reporting-Endpoints` injections.
    pub(crate) endpoints_injected: AtomicU64,
    /// Total `NEL` injections.
    pub(crate) nel_injected: AtomicU64,
    /// Total responses skipped due to insecure HTTP context.
    pub(crate) skipped_insecure: AtomicU64,
}

/// Precompiled frozen response headers for either the default policy or a path rule.
pub(crate) struct CompiledReportingPolicy {
    /// Suppresses all header mutations on matching responses when `true`.
    pub(crate) bypass: bool,
    /// Precompiled frozen `Reporting-Endpoints` header value, or `None` when empty.
    pub(crate) endpoints_header: Option<Box<str>>,
    /// Precompiled frozen JSON `NEL` header value, or `None` when disabled.
    pub(crate) nel_header: Option<Box<str>>,
}

/// Compiled segment-bounded prefix path override rule sorted longest-prefix first.
pub(crate) struct CompiledReportingPathRule {
    /// Normalized path prefix starting with `'/'`.
    pub(crate) prefix: Box<str>,
    /// Precompiled response-header policy for matching paths.
    pub(crate) policy: CompiledReportingPolicy,
}

/// Keep-alive reusable attribute slot storing a staged collector response kind.
pub(crate) struct ReportingPendingSlot {
    /// Whether a collector response is pending emission in `ReportingApiRequestHook::handle`.
    pub(crate) pending: bool,
    /// Preclassified response kind to emit.
    pub(crate) kind: IngestResponseKind,
}

/// Shared compiled state backing [`ReportingApiEngine`].
pub(crate) struct ReportingApiEngineInner {
    /// Default precompiled response-header policy.
    pub(crate) default_policy: CompiledReportingPolicy,
    /// Longest-prefix-first compiled path override rules.
    pub(crate) path_rules: Box<[CompiledReportingPathRule]>,
    /// 256-bit second-byte prefilter mask for `path_rules` (`prefix[1]` after leading `'/'`).
    pub(crate) path_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `path_rules`.
    pub(crate) path_rule_min_len: usize,
    /// Whether `path_rules` contains a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// Optional normalized exact path for the built-in report collector.
    pub(crate) ingest_path: Option<Box<str>>,
    /// Hard maximum collector request body length in bytes.
    pub(crate) max_body_bytes: usize,
    /// Bounded ring-buffer capacity for recent [`BrowserReport`] summaries.
    pub(crate) max_stored_reports: usize,
    /// Whether HTTPS secure-context gating is enabled.
    pub(crate) only_on_https: bool,
    /// Whether proxy scheme headers are trusted for HTTPS detection.
    pub(crate) trust_forwarded_proto: bool,
    /// Whether existing response headers suppress injection.
    pub(crate) skip_if_present: bool,
    /// Bounded FIFO ring buffer storing recent ingested reports.
    pub(crate) recent_reports: RwLock<VecDeque<BrowserReport>>,
    /// Optional callback sink notified for every accepted report batch.
    pub(crate) sink: Option<ReportSinkArc>,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[ReportingApiTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled, immutable, zero-allocation-hot-path W3C Reporting API v1 and NEL engine.
#[derive(Clone)]
pub struct ReportingApiEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<ReportingApiEngineInner>,
}

/// Process-wide singleton facade for installing and inspecting [`ReportingApiEngine`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ReportingApiPlugin;

/// Opt-in request middleware handling optional W3C report ingestion at priority `-64`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-64)]
pub struct ReportingApiRequestHook;

/// Opt-in response middleware injecting frozen `Reporting-Endpoints` and `NEL` headers at priority `-43`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-43)]
pub struct ReportingApiResponseHook;
