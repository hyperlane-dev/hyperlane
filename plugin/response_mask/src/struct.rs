use super::*;

/// Declarative configuration compiled into an immutable zero-allocation [`ResponseMaskEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ResponseMaskConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Whether to detect and mask Luhn-verified credit card PANs (13–19 digits).
    #[get(type(copy))]
    pub(crate) mask_credit_cards: bool,
    /// When `true`, preserves the last 4 digits of masked credit card numbers (`****-****-****-1234`).
    #[get(type(copy))]
    pub(crate) preserve_pan_last4: bool,
    /// Whether to detect and mask US Social Security Numbers (`XXX-XX-XXXX`).
    #[get(type(copy))]
    pub(crate) mask_ssn: bool,
    /// When `true`, preserves the last 4 digits of masked SSNs (`***-**-6789`).
    #[get(type(copy))]
    pub(crate) preserve_ssn_last4: bool,
    /// Whether to detect and mask email local parts (`j***@example.com`).
    #[get(type(copy))]
    pub(crate) mask_emails: bool,
    /// Whether to detect and scrub compact JWT bearer tokens (`eyJ...eyJ...`).
    #[get(type(copy))]
    pub(crate) mask_jwt: bool,
    /// Whether to redact string values belonging to `sensitive_json_fields` in JSON payloads.
    #[get(type(copy))]
    pub(crate) mask_json_fields: bool,
    /// Case-insensitive JSON field names whose string values are replaced with `redaction_placeholder`.
    pub(crate) sensitive_json_fields: Vec<String>,
    /// Case-insensitive response header names redacted or stripped according to `header_action`.
    pub(crate) sensitive_headers: Vec<String>,
    /// Action taken on matching response headers (`Redact` or `Strip`).
    #[get(type(copy))]
    pub(crate) header_action: MaskHeaderAction,
    /// Replacement text substituted for redacted JSON values and headers (default `"[REDACTED]"`).
    pub(crate) redaction_placeholder: String,
    /// ASCII case-insensitive MIME content-type prefixes or `+suffix` rules eligible for body scanning (empty = all non-excluded types).
    pub(crate) target_content_types: Vec<String>,
    /// ASCII case-insensitive MIME content-type prefixes skipped from body scanning.
    pub(crate) excluded_content_types: Vec<String>,
    /// When `true`, skips body scanning when `Content-Encoding` is set to a non-`identity` encoding.
    #[get(type(copy))]
    pub(crate) skip_compressed_responses: bool,
    /// Maximum response body size in bytes eligible for scanning (DoS cap).
    #[get(type(copy))]
    pub(crate) max_scan_bytes: usize,
    /// Exact normalized request paths bypassed from response masking.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes bypassed from response masking.
    pub(crate) excluded_prefixes: Vec<String>,
    /// When `true`, counts findings and updates summaries/telemetry without mutating response bodies or headers.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, stamps `X-Response-Mask-Redactions: <count>` when one or more findings occur.
    #[get(type(copy))]
    pub(crate) emit_redaction_header: bool,
}

/// Per-request redaction summary stashed in [`Context`] under [`RESPONSE_MASK_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct ResponseMaskSummary {
    /// Final policy decision for the request/response lifecycle.
    #[get(type(copy))]
    pub(crate) decision: ResponseMaskDecision,
    /// Total redactions across all detectors (body and headers).
    #[get(type(copy))]
    pub(crate) total_redactions: u32,
    /// Number of Luhn-verified credit card PAN redactions.
    #[get(type(copy))]
    pub(crate) pan_redactions: u32,
    /// Number of Social Security Number redactions.
    #[get(type(copy))]
    pub(crate) ssn_redactions: u32,
    /// Number of email address local-part redactions.
    #[get(type(copy))]
    pub(crate) email_redactions: u32,
    /// Number of JWT bearer token redactions.
    #[get(type(copy))]
    pub(crate) jwt_redactions: u32,
    /// Number of sensitive JSON field value redactions.
    #[get(type(copy))]
    pub(crate) json_field_redactions: u32,
    /// Number of sensitive response header redactions or strips.
    #[get(type(copy))]
    pub(crate) header_redactions: u32,
    /// Number of response body bytes inspected during this request.
    #[get(type(copy))]
    pub(crate) scanned_bytes: u64,
    /// Whether `monitor_only` audit mode was active for this response.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether the response body or headers were actively mutated.
    #[get(type(copy))]
    pub(crate) mutated: bool,
    /// Whether the request was explicitly bypassed via [`ResponseMaskPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`ResponseMaskEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ResponseMaskStats {
    /// Total requests evaluated by the request middleware hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses evaluated by the response middleware hook.
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Responses passed through because the engine was disabled.
    #[get(type(copy))]
    pub(crate) allowed_disabled: u64,
    /// Responses bypassed via [`ResponseMaskPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) allowed_bypassed: u64,
    /// Responses passed through because the request path matched an exclusion rule.
    #[get(type(copy))]
    pub(crate) allowed_excluded_path: u64,
    /// Responses whose body skipped scanning due to `Content-Type` MIME gating.
    #[get(type(copy))]
    pub(crate) allowed_excluded_mime: u64,
    /// Responses whose body skipped scanning because `Content-Encoding` was compressed.
    #[get(type(copy))]
    pub(crate) allowed_compressed: u64,
    /// Responses whose body skipped scanning because length exceeded `max_scan_bytes`.
    #[get(type(copy))]
    pub(crate) allowed_exceeds_max_scan: u64,
    /// Responses passed through because the body was empty and no headers matched.
    #[get(type(copy))]
    pub(crate) allowed_empty_body: u64,
    /// Responses passed through with zero allocations after the fast prefilter or scan found no PII/secrets.
    #[get(type(copy))]
    pub(crate) allowed_clean_fast_path: u64,
    /// Responses actively mutated with one or more redactions.
    #[get(type(copy))]
    pub(crate) responses_redacted: u64,
    /// Responses with detected findings observed under `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitor_only_findings: u64,
    /// Cumulative Luhn-verified credit card PAN redactions.
    #[get(type(copy))]
    pub(crate) pan_redactions: u64,
    /// Cumulative SSN redactions.
    #[get(type(copy))]
    pub(crate) ssn_redactions: u64,
    /// Cumulative email local-part redactions.
    #[get(type(copy))]
    pub(crate) email_redactions: u64,
    /// Cumulative JWT bearer token redactions.
    #[get(type(copy))]
    pub(crate) jwt_redactions: u64,
    /// Cumulative sensitive JSON field redactions.
    #[get(type(copy))]
    pub(crate) json_field_redactions: u64,
    /// Cumulative sensitive response header redactions or strips.
    #[get(type(copy))]
    pub(crate) header_redactions: u64,
    /// Cumulative response body bytes scanned.
    #[get(type(copy))]
    pub(crate) total_scanned_bytes: u64,
}

/// Thread-safe cloneable handle to a compiled lock-free [`ResponseMaskEngine`].
#[derive(Clone)]
pub struct ResponseMaskEngine {
    /// Shared immutable compiled policy, matcher tables, and 32-stripe atomic telemetry.
    pub(crate) inner: Arc<ResponseMaskEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-response-mask`.
pub struct ResponseMaskPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-161`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-161)]
pub struct ResponseMaskRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-5`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-5)]
pub struct ResponseMaskResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ResponseMaskTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Total responses evaluated.
    pub(crate) total_responses: AtomicU64,
    /// Allowed because disabled.
    pub(crate) allowed_disabled: AtomicU64,
    /// Allowed because bypassed.
    pub(crate) allowed_bypassed: AtomicU64,
    /// Allowed excluded path.
    pub(crate) allowed_excluded_path: AtomicU64,
    /// Allowed excluded MIME.
    pub(crate) allowed_excluded_mime: AtomicU64,
    /// Allowed compressed response.
    pub(crate) allowed_compressed: AtomicU64,
    /// Allowed exceeds `max_scan_bytes`.
    pub(crate) allowed_exceeds_max_scan: AtomicU64,
    /// Allowed empty body.
    pub(crate) allowed_empty_body: AtomicU64,
    /// Allowed clean fast path.
    pub(crate) allowed_clean_fast_path: AtomicU64,
    /// Responses actively redacted.
    pub(crate) responses_redacted: AtomicU64,
    /// Responses flagged in monitor-only mode.
    pub(crate) monitor_only_findings: AtomicU64,
    /// PAN redactions.
    pub(crate) pan_redactions: AtomicU64,
    /// SSN redactions.
    pub(crate) ssn_redactions: AtomicU64,
    /// Email redactions.
    pub(crate) email_redactions: AtomicU64,
    /// JWT redactions.
    pub(crate) jwt_redactions: AtomicU64,
    /// JSON field redactions.
    pub(crate) json_field_redactions: AtomicU64,
    /// Header redactions.
    pub(crate) header_redactions: AtomicU64,
    /// Scanned body bytes.
    pub(crate) total_scanned_bytes: AtomicU64,
}

/// 256-bit first-byte lookup mask rejecting non-matching prefixes or field keys in O(1).
#[derive(Clone, Copy, Default)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit lanes covering all 256 byte values.
    pub(crate) bits: [u64; 4],
}

/// Compiled case-insensitive matcher for sensitive JSON field names with O(1) first-byte and length prefilters.
pub(crate) struct JsonFieldMatcher {
    /// 256-bit mask of lowercase first bytes of configured field names.
    pub(crate) first_byte_mask: PrefixMask256,
    /// 64-bit bitmask of field name lengths (`1..=63`, bit 0 marks length `>= 64`).
    pub(crate) len_mask: u64,
    /// Deduplicated lowercase field names sorted by `(len, bytes)`.
    pub(crate) fields: Box<[Box<str>]>,
}

/// Counts of findings produced by one response body scan pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct BodyScanCounts {
    /// Number of credit card PAN findings.
    pub(crate) pan: u32,
    /// Number of SSN findings.
    pub(crate) ssn: u32,
    /// Number of email findings.
    pub(crate) email: u32,
    /// Number of JWT findings.
    pub(crate) jwt: u32,
    /// Number of sensitive JSON field findings.
    pub(crate) json_field: u32,
}

/// Immutable compiled policy and telemetry state shared inside [`ResponseMaskEngine`].
pub(crate) struct ResponseMaskEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Whether credit card PAN masking is active.
    pub(crate) mask_credit_cards: bool,
    /// Whether PAN last-4 digits are preserved.
    pub(crate) preserve_pan_last4: bool,
    /// Whether SSN masking is active.
    pub(crate) mask_ssn: bool,
    /// Whether SSN last-4 digits are preserved.
    pub(crate) preserve_ssn_last4: bool,
    /// Whether email local-part masking is active.
    pub(crate) mask_emails: bool,
    /// Whether JWT bearer token scrubbing is active.
    pub(crate) mask_jwt: bool,
    /// Whether sensitive JSON key-value redaction is active.
    pub(crate) mask_json_fields: bool,
    /// Precomputed SIMD/SWAR trigger bitmask (`TRIGGER_*`).
    pub(crate) trigger_flags: u8,
    /// Compiled sensitive JSON field matcher.
    pub(crate) json_fields: JsonFieldMatcher,
    /// Deduplicated lowercase sensitive response header names.
    pub(crate) sensitive_headers: Box<[Box<str>]>,
    /// 256-bit first-byte mask prefiltering sensitive response header names.
    pub(crate) sensitive_header_first_mask: PrefixMask256,
    /// 64-bit length mask prefiltering sensitive response header lengths.
    pub(crate) sensitive_header_len_mask: u64,
    /// Action taken on matching response headers.
    pub(crate) header_action: MaskHeaderAction,
    /// Redaction placeholder string.
    pub(crate) redaction_placeholder: Box<str>,
    /// Lowercase MIME content-type prefixes eligible for body scanning.
    pub(crate) target_content_types: Box<[Box<str>]>,
    /// Lowercase MIME content-type prefixes excluded from body scanning.
    pub(crate) excluded_content_types: Box<[Box<str>]>,
    /// Whether to skip body scanning when `Content-Encoding` is compressed.
    pub(crate) skip_compressed_responses: bool,
    /// Maximum body size in bytes eligible for scanning.
    pub(crate) max_scan_bytes: usize,
    /// Whether any exact or prefix path exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// 64-bit length mask prefiltering exact excluded path lengths.
    pub(crate) excluded_exact_len_mask: u64,
    /// Flat linear table of normalized exact excluded paths when count `<= EXACT_LINEAR_THRESHOLD`.
    pub(crate) excluded_exact_small: Box<[Box<str>]>,
    /// HashSet fallback for large exact excluded path lists.
    pub(crate) excluded_exact_set: HashSet<Box<str>>,
    /// 256-bit first-byte mask prefiltering prefix exclusions after the leading `/`.
    pub(crate) excluded_prefix_mask: PrefixMask256,
    /// Whether `"/"` itself is excluded as a prefix.
    pub(crate) excluded_root_prefix: bool,
    /// Normalized segment-bounded excluded path prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Audit-only flag suppressing body and header mutations.
    pub(crate) monitor_only: bool,
    /// Whether to emit `X-Response-Mask-Redactions` when redactions occur.
    pub(crate) emit_redaction_header: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry_stripes: Box<TelemetryStripeArray>,
}
