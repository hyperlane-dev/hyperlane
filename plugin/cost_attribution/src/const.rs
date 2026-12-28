/// Context attribute key storing the per-request [`CostAttributionSummary`](crate::CostAttributionSummary).
pub const COST_ATTRIBUTION_ATTR: &str = "hyperlane.cost_attribution.summary";

/// Response header name reporting the exact integer micro-credits charged for this request.
pub const HEADER_REQUEST_COST_UNITS: &str = "X-Request-Cost-Units";

/// Response header name reporting the tenant's cumulative ledger micro-credit total.
pub const HEADER_TENANT_COST_TOTAL: &str = "X-Tenant-Cost-Total";

/// Response header name reporting the matched route cost tier label.
pub const HEADER_COST_ROUTE_TIER: &str = "X-Cost-Route-Tier";

/// Response header name emitted when a tenant reaches or exceeds its soft budget threshold.
pub const HEADER_COST_BUDGET_WARNING: &str = "X-Cost-Budget-Warning";

/// Default HTTP status code emitted for hard prepaid budget exhaustion (`402 Payment Required`).
pub const STATUS_PAYMENT_REQUIRED: usize = 402;

/// Alternate HTTP status code emitted for rate/budget exhaustion (`429 Too Many Requests`).
pub const STATUS_TOO_MANY_REQUESTS: usize = 429;

/// Fixed-point basis-points unity denominator (`10_000 = 1.00x` multiplier / `100%` weight).
pub const COST_BPS_SCALE: u64 = 10_000;

/// Maximum permitted tenant identifier byte length (`64` bytes).
pub const MAX_TENANT_ID_LEN: usize = 64;

/// Default tenant request header name (`x-tenant-id`).
pub const DEFAULT_TENANT_HEADER: &str = "x-tenant-id";

/// Alternate API-key request header name (`x-api-key`).
pub const DEFAULT_API_KEY_HEADER: &str = "x-api-key";

/// Default fallback tenant identifier when extraction yields no valid tenant ID.
pub const DEFAULT_TENANT_ID: &str = "anonymous";

/// Default route cost tier label when no route-prefix rule matches.
pub const DEFAULT_ROUTE_TIER: &str = "standard";

/// Default `Content-Type` header emitted on hard budget rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body payload emitted on hard budget rejection responses.
pub const DEFAULT_REJECT_BODY: &str = "Cost Budget Exceeded";

/// Default base request micro-credit cost for `SaasApiTiered` (`100` micro-credits).
pub const SAAS_BASE_REQUEST_UNITS: u64 = 100;

/// Default ingress KiB micro-credit cost for `SaasApiTiered` (`10` micro-credits/KiB).
pub const SAAS_INGRESS_UNITS_PER_KIB: u64 = 10;

/// Default egress KiB micro-credit cost for `SaasApiTiered` (`25` micro-credits/KiB).
pub const SAAS_EGRESS_UNITS_PER_KIB: u64 = 25;

/// Default compute millisecond micro-credit cost for `SaasApiTiered` (`5` micro-credits/ms).
pub const SAAS_COMPUTE_UNITS_PER_MS: u64 = 5;

/// Default base request micro-credit cost for `EgressMeteredCdn` (`20` micro-credits).
pub const CDN_BASE_REQUEST_UNITS: u64 = 20;

/// Default egress KiB micro-credit cost for `EgressMeteredCdn` (`50` micro-credits/KiB).
pub const CDN_EGRESS_UNITS_PER_KIB: u64 = 50;

/// Default base request micro-credit cost for `ComputeHeavyAi` (`500` micro-credits).
pub const AI_BASE_REQUEST_UNITS: u64 = 500;

/// Default ingress KiB micro-credit cost for `ComputeHeavyAi` (`40` micro-credits/KiB).
pub const AI_INGRESS_UNITS_PER_KIB: u64 = 40;

/// Default egress KiB micro-credit cost for `ComputeHeavyAi` (`80` micro-credits/KiB).
pub const AI_EGRESS_UNITS_PER_KIB: u64 = 80;

/// Default compute millisecond micro-credit cost for `ComputeHeavyAi` (`100` micro-credits/ms).
pub const AI_COMPUTE_UNITS_PER_MS: u64 = 100;

/// Default soft budget warning threshold for `StrictPrepaidBudget` (`800_000` micro-credits).
pub const PREPAID_SOFT_BUDGET_UNITS: u64 = 800_000;

/// Default hard budget ceiling for `StrictPrepaidBudget` (`1_000_000` micro-credits).
pub const PREPAID_HARD_BUDGET_UNITS: u64 = 1_000_000;

/// Preformatted `Context` map key for [`COST_ATTRIBUTION_ATTR`](crate::COST_ATTRIBUTION_ATTR).
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.cost_attribution.summary\")";

/// Preformatted `Context` map key for [`REQUEST_STATE_ATTR`].
pub(crate) const ATTR_REQUEST_STATE_MAP_KEY: &str =
    "External(\"hyperlane.cost_attribution.req_state\")";

/// Maximum `HashMap` capacity treated as compact for linear scans avoiding SipHash overhead.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Number of cache-line-aligned per-tenant ledger shards (`64` shards).
pub(crate) const LEDGER_SHARD_COUNT: usize = 64;

/// Bitmask indexing into the 64 ledger shards.
pub(crate) const LEDGER_SHARD_MASK: usize = LEDGER_SHARD_COUNT - 1;

/// Number of lock-free tenant ledger slots per shard (`64 * 16 = 1024` direct lock-free tenant slots).
pub(crate) const LEDGER_SLOTS_PER_SHARD: usize = 16;

/// Bitmask indexing into per-shard tenant ledger slots.
pub(crate) const LEDGER_SLOT_MASK: usize = LEDGER_SLOTS_PER_SHARD - 1;

/// Ledger slot state indicating an unused slot.
pub(crate) const SLOT_STATE_EMPTY: u8 = 0;

/// Ledger slot state indicating an initialized active tenant slot.
pub(crate) const SLOT_STATE_ACTIVE: u8 = 1;

/// Threshold switching exact excluded-path tables from flat linear scan to `HashSet`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 16;

/// Stack capacity for formatting decimal `u64` header values without allocation.
pub(crate) const DECIMAL_STACK_CAP: usize = 20;

/// KiB rounding addend (`1023` bytes) for branch-free ceiling KiB computation.
pub(crate) const KIB_ROUND_ADDEND: u64 = 1023;

/// Right-shift count dividing bytes by `1024`.
pub(crate) const KIB_SHIFT: u32 = 10;

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Soft budget warning header value label.
pub(crate) const BUDGET_WARNING_SOFT: &str = "soft-threshold-exceeded";

/// Hard budget warning header value label used in `monitor_only` mode.
pub(crate) const BUDGET_WARNING_HARD_MONITORED: &str = "hard-ceiling-monitored";

/// HTTP/1.1 wire prefix for frozen budget-exhausted rejection frames.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for `402 Payment Required`.
pub(crate) const REASON_PAYMENT_REQUIRED: &str = "Payment Required";

/// Reason phrase for `429 Too Many Requests`.
pub(crate) const REASON_TOO_MANY_REQUESTS: &str = "Too Many Requests";

/// Generic reason phrase for other configured `4xx`/`5xx` rejection codes.
pub(crate) const REASON_BUDGET_EXCEEDED: &str = "Cost Budget Exceeded";

/// Wire line prefix for `content-type:`.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// Wire line prefix for `content-length:`.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// Wire line for `x-cost-budget-warning: hard-ceiling-exceeded`.
pub(crate) const WIRE_BUDGET_EXHAUSTED_HEADER: &str =
    "x-cost-budget-warning: hard-ceiling-exceeded\r\n";

/// Wire line for `connection: keep-alive`.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// FNV-1a 64-bit offset basis for lock-free tenant key hashing.
pub(crate) const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime multiplier.
pub(crate) const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Preset route prefix for SaaS high-cost compute endpoints.
pub(crate) const PRESET_PREFIX_SEARCH: &str = "/api/search";

/// Preset route prefix for SaaS export endpoints.
pub(crate) const PRESET_PREFIX_EXPORT: &str = "/api/export";

/// Preset route prefix for CDN media endpoints.
pub(crate) const PRESET_PREFIX_MEDIA: &str = "/media";

/// Preset route prefix for AI inference endpoints.
pub(crate) const PRESET_PREFIX_INFERENCE: &str = "/v1/inference";

/// Preset route prefix for AI embeddings endpoints.
pub(crate) const PRESET_PREFIX_EMBEDDINGS: &str = "/v1/embeddings";

/// Preset tier name for search routes.
pub(crate) const PRESET_TIER_SEARCH: &str = "search";

/// Preset tier name for export routes.
pub(crate) const PRESET_TIER_EXPORT: &str = "bulk-export";

/// Preset tier name for media routes.
pub(crate) const PRESET_TIER_MEDIA: &str = "cdn-media";

/// Preset tier name for AI inference routes.
pub(crate) const PRESET_TIER_AI_INFERENCE: &str = "ai-inference";

/// Preset tier name for AI embeddings routes.
pub(crate) const PRESET_TIER_AI_EMBEDDINGS: &str = "ai-embeddings";

/// Diagnostic message prefix for invalid path exclusion or route prefix rule.
pub(crate) const ERR_MSG_INVALID_PATH_RULE: &str = "invalid cost attribution path rule: ";

/// Diagnostic message prefix for invalid route tier label.
pub(crate) const ERR_MSG_INVALID_TIER: &str = "invalid cost attribution route tier: ";

/// Diagnostic message prefix for invalid route multiplier (zero).
pub(crate) const ERR_MSG_INVALID_MULTIPLIER: &str = "cost route multiplier_bps must be positive";

/// Diagnostic message prefix for invalid tenant header or cookie name.
pub(crate) const ERR_MSG_INVALID_EXTRACTOR: &str = "invalid tenant extractor name: ";

/// Diagnostic message prefix for invalid default or budget-rule tenant ID.
pub(crate) const ERR_MSG_INVALID_TENANT_ID: &str = "invalid tenant identifier: ";

/// Diagnostic message prefix for inverted budget thresholds (`soft > hard`).
pub(crate) const ERR_MSG_INVALID_BUDGET_RANGE: &str =
    "soft_budget_units cannot exceed hard_budget_units";

/// Diagnostic message prefix for invalid rejection HTTP status code.
pub(crate) const ERR_MSG_INVALID_REJECT_STATUS: &str = "invalid cost reject status code: ";

/// Diagnostic message prefix for invalid rejection header value.
pub(crate) const ERR_MSG_INVALID_HEADER_VALUE: &str = "invalid cost reject header value: ";

/// Diagnostic message for duplicate global plugin initialization.
pub(crate) const ERR_MSG_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-cost-attribution is already initialized";

/// Lookup table marking valid ASCII tenant identifier bytes (`[A-Za-z0-9._:-]`).
pub(crate) const TENANT_ID_VALID_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut byte: usize = 0;
    while byte < 256 {
        let ch: u8 = byte as u8;
        let is_lower: bool = ch >= b'a' && ch <= b'z';
        let is_upper: bool = ch >= b'A' && ch <= b'Z';
        let is_digit: bool = ch >= b'0' && ch <= b'9';
        let is_alpha: bool = is_lower || is_upper;
        let is_alnum: bool = is_alpha || is_digit;
        let is_punct_a: bool = ch == b'.' || ch == b'_';
        let is_punct_b: bool = ch == b'-' || ch == b':';
        let is_punct: bool = is_punct_a || is_punct_b;
        table[byte] = is_alnum || is_punct;
        byte += 1;
    }
    table
};
