/// Context attribute key storing the per-request [`ResponseMaskSummary`](crate::ResponseMaskSummary).
pub const RESPONSE_MASK_ATTR: &str = "hyperlane_plugin_response_mask_summary";

/// Context attribute key flagging a request to bypass response redaction.
pub const RESPONSE_MASK_BYPASS_ATTR: &str = "hyperlane_plugin_response_mask_bypass";

/// Optional response header reporting the total number of redactions performed or observed.
pub const RESPONSE_MASK_REDACTIONS_HEADER: &str = "x-response-mask-redactions";

/// Default maximum response body size in bytes scanned for PII/secrets (`1 MiB`).
pub const DEFAULT_MAX_SCAN_BYTES: usize = 1024 * 1024;

/// Default replacement placeholder used for sensitive JSON values and redacted headers.
pub const DEFAULT_REDACTION_PLACEHOLDER: &str = "[REDACTED]";

/// Replacement token emitted when a JWT bearer token is scrubbed from a response body.
pub const DEFAULT_JWT_PLACEHOLDER: &str = "[REDACTED_JWT]";

/// Default sensitive JSON key names redacted when `mask_json_fields` is enabled.
pub const DEFAULT_SENSITIVE_JSON_FIELDS: [&str; 10] = [
    "password",
    "secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "private_key",
    "client_secret",
];

/// Default sensitive response header names redacted or stripped on outbound responses.
pub const DEFAULT_SENSITIVE_HEADERS: [&str; 4] =
    ["set-cookie", "x-api-key", "authorization", "x-auth-token"];

/// Default textual and structured MIME content-type prefixes eligible for body scanning.
pub const DEFAULT_TARGET_CONTENT_TYPES: [&str; 6] = [
    "application/json",
    "application/problem+json",
    "application/xml",
    "application/x-www-form-urlencoded",
    "text/",
    "+json",
];

/// Default binary MIME content-type prefixes excluded from response body scanning.
pub const DEFAULT_EXCLUDED_CONTENT_TYPES: [&str; 5] = [
    "image/",
    "video/",
    "audio/",
    "font/",
    "application/octet-stream",
];

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread index into `0..STRIPE_COUNT`.
pub(crate) const STRIPE_MASK: usize = STRIPE_COUNT - 1;

/// Maximum exact excluded path count kept in a flat linear array before switching to a `HashSet`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 16;

/// Small-map linear scan capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Preformatted `Context::attributes` map key for [`RESPONSE_MASK_ATTR`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane_plugin_response_mask_summary\")";

/// Preformatted `Context::attributes` map key for [`RESPONSE_MASK_BYPASS_ATTR`].
pub(crate) const ATTR_BYPASS_MAP_KEY: &str = "External(\"hyperlane_plugin_response_mask_bypass\")";

/// Maximum decimal digits needed to format a `u32` or `u64` redaction count on the stack.
pub(crate) const DECIMAL_STACK_CAP: usize = 20;

/// Minimum credit card PAN digit count under ISO/IEC 7812.
pub(crate) const PAN_MIN_DIGITS: usize = 13;

/// Maximum credit card PAN digit count under ISO/IEC 7812.
pub(crate) const PAN_MAX_DIGITS: usize = 19;

/// Number of trailing digits preserved when `preserve_pan_last4` or `preserve_ssn_last4` is enabled.
pub(crate) const LAST4_DIGITS: usize = 4;

/// Fixed byte length of a formatted `XXX-XX-XXXX` Social Security Number.
pub(crate) const SSN_BYTE_LEN: usize = 11;

/// Minimum length of each Base64URL segment in a recognized JWT bearer token.
pub(crate) const JWT_MIN_SEGMENT_LEN: usize = 4;

/// Fixed prefix bytes identifying a compact Base64URL-encoded JSON JWT header or payload (`eyJ`).
pub(crate) const JWT_PREFIX_BYTES: &[u8] = b"eyJ";

/// Literal `identity` token for uncompressed `Content-Encoding` headers.
pub(crate) const IDENTITY_ENCODING: &str = "identity";

/// Replacement slice written when masking an email local part (`***`).
pub(crate) const EMAIL_MASK_STARS: &[u8] = b"***";

/// Masked prefix for SSN when preserving the last four digits (`***-**-`).
pub(crate) const SSN_MASK_PREFIX: &[u8] = b"***-**-";

/// Fully masked SSN literal (`***-**-****`).
pub(crate) const SSN_MASK_FULL: &[u8] = b"***-**-****";

/// Bit flag enabling ASCII digit (`'0'..='9'`) trigger detection in the SIMD/SWAR prefilter.
pub(crate) const TRIGGER_DIGITS: u8 = 0b0001;

/// Bit flag enabling email (`'@'`), trigger detection in the SIMD/SWAR prefilter.
pub(crate) const TRIGGER_AT: u8 = 0b0010;

/// Bit flag enabling JWT (`'e'`) trigger detection in the SIMD/SWAR prefilter.
pub(crate) const TRIGGER_JWT_E: u8 = 0b0100;

/// Bit flag enabling JSON field (`'"'`) trigger detection in the SIMD/SWAR prefilter.
pub(crate) const TRIGGER_QUOTE: u8 = 0b1000;

/// CPUID leaf 1 ECX bit 9 indicating x86_64 SSSE3 (`pshufb`) support.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) const CPUID_ECX_SSSE3_BIT: u32 = 1 << 9;

/// Two-digit ASCII lookup table for branchless decimal integer formatting.
pub(crate) const DIGITS_200: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Debug struct label for [`ResponseMaskEngine`](crate::ResponseMaskEngine).
pub(crate) const ENGINE_DEBUG_NAME: &str = "ResponseMaskEngine";

/// Error display message for invalid `max_scan_bytes`.
pub(crate) const ERR_INVALID_MAX_SCAN_BYTES: &str =
    "response-mask max_scan_bytes must be greater than zero";

/// Error display message for already-initialized global engine.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "response-mask plugin is already initialized";

/// Allowed ASCII punctuation bytes inside RFC 9110 HTTP header field names.
pub(crate) const HEADER_TOKEN_PUNCT: &[u8] = b"!#$%&'*+-.^_`|~";

/// Allowed ASCII punctuation bytes inside email local parts.
pub(crate) const EMAIL_LOCAL_PUNCT: &[u8] = b"._%+-";

/// Sensitive JSON field names enabled by [`ResponseMaskPreset::PciDssStrict`](crate::ResponseMaskPreset::PciDssStrict).
pub(crate) const PCI_DSS_JSON_FIELDS: [&str; 7] = [
    "card_number",
    "cvv",
    "cvc",
    "pan",
    "password",
    "secret",
    "api_key",
];

/// Sensitive response header names enabled by [`ResponseMaskPreset::PciDssStrict`](crate::ResponseMaskPreset::PciDssStrict).
pub(crate) const PCI_DSS_HEADERS: [&str; 2] = ["set-cookie", "authorization"];

/// Sensitive response header names enabled by [`ResponseMaskPreset::GdprPii`](crate::ResponseMaskPreset::GdprPii).
pub(crate) const GDPR_HEADERS: [&str; 1] = ["set-cookie"];

/// Sensitive response header names enabled by [`ResponseMaskPreset::ApiSecretGuard`](crate::ResponseMaskPreset::ApiSecretGuard).
pub(crate) const API_SECRET_HEADERS: [&str; 3] = ["x-api-key", "authorization", "x-auth-token"];
