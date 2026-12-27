/// Canonical lowercase `Permissions-Policy` response header name.
pub const HEADER_PERMISSIONS_POLICY: &str = "permissions-policy";

/// Canonical lowercase `Cross-Origin-Opener-Policy` response header name.
pub const HEADER_COOP: &str = "cross-origin-opener-policy";

/// Canonical lowercase `Cross-Origin-Embedder-Policy` response header name.
pub const HEADER_COEP: &str = "cross-origin-embedder-policy";

/// Canonical lowercase `Cross-Origin-Resource-Policy` response header name.
pub const HEADER_CORP: &str = "cross-origin-resource-policy";

/// Canonical lowercase `Origin-Agent-Cluster` response header name.
pub const HEADER_ORIGIN_AGENT_CLUSTER: &str = "origin-agent-cluster";

/// Canonical lowercase `Document-Policy` response header name.
pub const HEADER_DOCUMENT_POLICY: &str = "document-policy";

/// Canonical lowercase `Sec-Fetch-Site` request header name.
pub const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Canonical lowercase `Sec-Fetch-Mode` request header name.
pub const HEADER_SEC_FETCH_MODE: &str = "sec-fetch-mode";

/// Canonical lowercase `Sec-Fetch-Dest` request header name.
pub const HEADER_SEC_FETCH_DEST: &str = "sec-fetch-dest";

/// Structured-field boolean true value emitted on `Origin-Agent-Cluster`.
pub const ORIGIN_AGENT_CLUSTER_VALUE: &str = "?1";

/// Default plain-text body emitted on `403 Forbidden` Fetch Metadata rejections.
pub const DEFAULT_FETCH_METADATA_REJECTED_BODY: &str = "Forbidden by Fetch Metadata policy";

/// Context attribute key storing the per-request [`crate::PermissionsPolicyDecision`].
pub const ATTR_PERMISSIONS_POLICY_DECISION: &str = "hyperlane_plugin_permissions_policy_decision";

/// Number of cache-line-aligned atomic telemetry stripes eliminating cross-core false sharing.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Path count threshold above which exact exclusions switch from linear scan to `XxHash3_64` lookup.
pub(crate) const EXCLUDE_HASH_THRESHOLD: usize = 8;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Preformatted internal context attribute map key for [`crate::PermissionsPolicyDecision`].
pub(crate) const ATTR_DECISION_MAP_KEY: &str =
    "External(\"hyperlane_plugin_permissions_policy_decision\")";

/// Preformatted internal context attribute map key stashing a pending `403 Forbidden` rejection.
pub(crate) const ATTR_PENDING_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_permissions_policy_pending_reject\")";

/// Plain-text `Content-Type` header emitted on `403 Forbidden` Fetch Metadata responses.
pub(crate) const REJECTED_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// W3C feature token for `camera`.
pub(crate) const FEATURE_CAMERA: &str = "camera";

/// W3C feature token for `microphone`.
pub(crate) const FEATURE_MICROPHONE: &str = "microphone";

/// W3C feature token for `geolocation`.
pub(crate) const FEATURE_GEOLOCATION: &str = "geolocation";

/// W3C feature token for `payment`.
pub(crate) const FEATURE_PAYMENT: &str = "payment";

/// W3C feature token for `usb`.
pub(crate) const FEATURE_USB: &str = "usb";

/// W3C feature token for `fullscreen`.
pub(crate) const FEATURE_FULLSCREEN: &str = "fullscreen";

/// W3C feature token for `autoplay`.
pub(crate) const FEATURE_AUTOPLAY: &str = "autoplay";

/// W3C feature token for `clipboard-read`.
pub(crate) const FEATURE_CLIPBOARD_READ: &str = "clipboard-read";

/// W3C feature token for `clipboard-write`.
pub(crate) const FEATURE_CLIPBOARD_WRITE: &str = "clipboard-write";

/// W3C feature token for `display-capture`.
pub(crate) const FEATURE_DISPLAY_CAPTURE: &str = "display-capture";

/// W3C feature token for `accelerometer`.
pub(crate) const FEATURE_ACCELEROMETER: &str = "accelerometer";

/// W3C feature token for `gyroscope`.
pub(crate) const FEATURE_GYROSCOPE: &str = "gyroscope";

/// W3C feature token for `magnetometer`.
pub(crate) const FEATURE_MAGNETOMETER: &str = "magnetometer";

/// W3C feature token for `browsing-topics`.
pub(crate) const FEATURE_BROWSING_TOPICS: &str = "browsing-topics";

/// W3C feature token for `interest-cohort`.
pub(crate) const FEATURE_INTEREST_COHORT: &str = "interest-cohort";

/// COOP header value `unsafe-none`.
pub(crate) const COOP_UNSAFE_NONE: &str = "unsafe-none";

/// COOP header value `same-origin-allow-popups`.
pub(crate) const COOP_SAME_ORIGIN_ALLOW_POPUPS: &str = "same-origin-allow-popups";

/// COOP header value `same-origin`.
pub(crate) const COOP_SAME_ORIGIN: &str = "same-origin";

/// COEP header value `unsafe-none`.
pub(crate) const COEP_UNSAFE_NONE: &str = "unsafe-none";

/// COEP header value `require-corp`.
pub(crate) const COEP_REQUIRE_CORP: &str = "require-corp";

/// COEP header value `credentialless`.
pub(crate) const COEP_CREDENTIALLESS: &str = "credentialless";

/// CORP header value `same-site`.
pub(crate) const CORP_SAME_SITE: &str = "same-site";

/// CORP header value `same-origin`.
pub(crate) const CORP_SAME_ORIGIN: &str = "same-origin";

/// CORP header value `cross-origin`.
pub(crate) const CORP_CROSS_ORIGIN: &str = "cross-origin";

/// `Sec-Fetch-Site` token `same-origin`.
pub(crate) const FETCH_SITE_SAME_ORIGIN: &str = "same-origin";

/// `Sec-Fetch-Site` token `same-site`.
pub(crate) const FETCH_SITE_SAME_SITE: &str = "same-site";

/// `Sec-Fetch-Site` token `none`.
pub(crate) const FETCH_SITE_NONE: &str = "none";

/// `Sec-Fetch-Mode` token `navigate`.
pub(crate) const FETCH_MODE_NAVIGATE: &str = "navigate";

/// `Sec-Fetch-Dest` token `object`.
pub(crate) const FETCH_DEST_OBJECT: &str = "object";

/// `Sec-Fetch-Dest` token `embed`.
pub(crate) const FETCH_DEST_EMBED: &str = "embed";

/// Allowlist serialization token for `None` (`()`).
pub(crate) const ALLOWLIST_NONE: &str = "()";

/// Allowlist serialization token for `SelfOnly` (`(self)`).
pub(crate) const ALLOWLIST_SELF: &str = "(self)";

/// Allowlist serialization token for `Any` (`*`).
pub(crate) const ALLOWLIST_ANY: &str = "*";

/// Allowlist prefix for `SelfAndOrigins` (`(self`).
pub(crate) const ALLOWLIST_SELF_PREFIX: &str = "(self";

/// HTTP origin scheme prefix `http://`.
pub(crate) const SCHEME_HTTP: &str = "http://";

/// HTTPS origin scheme prefix `https://`.
pub(crate) const SCHEME_HTTPS: &str = "https://";

/// Root path constant `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Error display prefix for invalid custom Permissions-Policy directive names.
pub(crate) const ERR_INVALID_DIRECTIVE_PREFIX: &str = "invalid Permissions-Policy directive: ";

/// Error display prefix for invalid allowlist or trusted origin URLs.
pub(crate) const ERR_INVALID_ORIGIN_PREFIX: &str = "invalid origin value: ";

/// Error display text for invalid `Document-Policy` header values.
pub(crate) const ERR_INVALID_DOCUMENT_POLICY: &str =
    "invalid Document-Policy value: must be non-empty printable ASCII";

/// Error display prefix for invalid path or prefix entries.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid path or prefix: ";

/// Error display text when `PermissionsPolicyPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "PermissionsPolicyPlugin has already been initialized";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';
