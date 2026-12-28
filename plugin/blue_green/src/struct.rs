use super::*;

/// Per-route Blue/Green override rule pinning matching paths to a slot or exempting them.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BlueGreenRouteRule {
    /// Normalized path or segment-bounded prefix (e.g. `"/healthz"` or `"/api/payments"`).
    pub(crate) path: String,
    /// When `true`, matches `path` and any `/`-delimited sub-path; when `false`, matches exact path only.
    #[get(type(copy))]
    pub(crate) is_prefix: bool,
    /// Pin or bypass policy applied to matching requests.
    #[get(type(copy))]
    pub(crate) pin: RouteSlotPin,
}

/// Declarative configuration compiled into an immutable lock-free [`BlueGreenEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BlueGreenConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Initial active deployment slot (`DeploymentSlot::Blue` by default).
    #[get(type(copy))]
    pub(crate) initial_active_slot: DeploymentSlot,
    /// Initial gradual ramp/drain weight in basis points (`0..=10_000`) routed to the standby slot.
    #[get(type(copy))]
    pub(crate) initial_ramp_bps: u16,
    /// Upstream pool name injected into `X-Target-Pool` when routed to Blue.
    pub(crate) blue_pool: String,
    /// Upstream pool name injected into `X-Target-Pool` when routed to Green.
    pub(crate) green_pool: String,
    /// Request header carrying explicit slot overrides (`blue|green`).
    pub(crate) override_header: String,
    /// Preview cookie name carrying explicit or sticky slot affinity (`blue|green`).
    pub(crate) preview_cookie: String,
    /// Whether `override_header` is inspected for slot overrides.
    #[get(type(copy))]
    pub(crate) accept_override_header: bool,
    /// Whether `preview_cookie` is inspected for slot overrides.
    #[get(type(copy))]
    pub(crate) accept_preview_cookie: bool,
    /// When `true`, any caller may use preview overrides; when `false`, requires trusted CIDR/loopback or valid `preview_token`.
    #[get(type(copy))]
    pub(crate) allow_public_overrides: bool,
    /// Request header carrying the internal preview authorization token.
    pub(crate) preview_token_header: String,
    /// Optional shared secret authorizing preview overrides from outside trusted CIDRs.
    #[get(type(clone))]
    pub(crate) preview_token: Option<String>,
    /// Trusted internal IPv4/IPv6 CIDR ranges permitted to submit preview overrides without a token.
    pub(crate) trusted_preview_cidrs: Vec<String>,
    /// When `true`, loopback peers (`127.0.0.0/8`, `::1`) are authorized for preview overrides.
    #[get(type(copy))]
    pub(crate) allow_loopback_overrides: bool,
    /// Request header carrying the sticky cohort key for deterministic gradual ramp hashing.
    pub(crate) cohort_header: String,
    /// Optional cookie name consulted as secondary sticky cohort key.
    #[get(type(clone))]
    pub(crate) cohort_cookie: Option<String>,
    /// Hash seed mixed into `XxHash3_64` cohort bucketing.
    pub(crate) hash_seed: String,
    /// Fallback cohort key when neither header, cookie, nor peer IP is present.
    pub(crate) fallback_cohort: String,
    /// Downstream request header injected with the selected upstream pool name.
    pub(crate) target_pool_header: String,
    /// Downstream request header injected with the selected color (`blue|green`).
    pub(crate) deployment_color_header: String,
    /// Response header stamped with the serving deployment slot (`blue|green`).
    pub(crate) served_by_header: String,
    /// When `true`, injects `target_pool_header` and `deployment_color_header` on incoming requests.
    #[get(type(copy))]
    pub(crate) inject_downstream_headers: bool,
    /// When `true`, stamps `served_by_header` on outgoing responses.
    #[get(type(copy))]
    pub(crate) emit_response_header: bool,
    /// When `true`, emits a precompiled sticky `Set-Cookie` header matching the selected slot.
    #[get(type(copy))]
    pub(crate) emit_sticky_cookie: bool,
    /// When `true`, appends `; Secure` to emitted sticky `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) sticky_cookie_secure: bool,
    /// `Max-Age` in seconds for emitted sticky `Set-Cookie` headers (`0` omits `Max-Age`).
    #[get(type(copy))]
    pub(crate) sticky_cookie_max_age_secs: u64,
    /// When `true`, merges `Vary` headers with active override/cohort selectors.
    #[get(type(copy))]
    pub(crate) emit_vary_header: bool,
    /// Minimum cooldown in milliseconds between consecutive cutover or rollback operations.
    #[get(type(copy))]
    pub(crate) min_cooldown_ms: u64,
    /// Enables automatic rolling-window `5xx` error-rate rollback.
    #[get(type(copy))]
    pub(crate) auto_rollback_enabled: bool,
    /// Rolling error window duration in milliseconds.
    #[get(type(copy))]
    pub(crate) error_window_ms: u64,
    /// Minimum responses observed inside a window before automatic rollback triggers.
    #[get(type(copy))]
    pub(crate) auto_rollback_min_samples: u64,
    /// `5xx` error-rate threshold in basis points (`1..=10_000`) triggering automatic rollback.
    #[get(type(copy))]
    pub(crate) auto_rollback_error_bps: u16,
    /// Per-route slot pins and bypass rules.
    pub(crate) route_rules: Vec<BlueGreenRouteRule>,
    /// Dry-run auditing mode recording decisions and telemetry without mutating headers or auto-rolling back.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Outcome of an atomic deployment slot transition (`cutover`, `rollback`, or `switch_to`).
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BlueGreenTransition {
    /// Active deployment slot prior to the transition.
    #[get(type(copy))]
    pub(crate) previous_slot: DeploymentSlot,
    /// Active deployment slot after the transition.
    #[get(type(copy))]
    pub(crate) active_slot: DeploymentSlot,
    /// Monotonic transition epoch after the operation.
    #[get(type(copy))]
    pub(crate) epoch: u64,
    /// `true` when the active slot actually changed.
    #[get(type(copy))]
    pub(crate) changed: bool,
    /// `true` when triggered by automatic `5xx` error-rate rollback.
    #[get(type(copy))]
    pub(crate) automatic: bool,
}

/// Zero-allocation per-request routing summary stashed in [`Context`] under [`BLUE_GREEN_SUMMARY_ATTR`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BlueGreenSummary {
    /// Final selected deployment slot for this request.
    #[get(type(copy))]
    pub(crate) selected_slot: DeploymentSlot,
    /// Active deployment slot observed when the request entered.
    #[get(type(copy))]
    pub(crate) active_slot: DeploymentSlot,
    /// Decision reason explaining why `selected_slot` was chosen.
    #[get(type(copy))]
    pub(crate) decision: BlueGreenDecision,
    /// Deterministic `XxHash3_64` bucket (`0..10_000`) when gradual ramp bucketing ran.
    #[get(type(copy))]
    pub(crate) bucket: u16,
    /// Active gradual ramp weight (`0..=10_000`) observed at evaluation time.
    #[get(type(copy))]
    pub(crate) ramp_bps: u16,
    /// Monotonic cutover epoch observed at evaluation time.
    #[get(type(copy))]
    pub(crate) epoch: u64,
    /// `true` when the request already presented a preview cookie matching `selected_slot`.
    #[get(type(copy))]
    pub(crate) had_matching_cookie: bool,
    /// `true` when an unauthorized preview override header or cookie was ignored.
    #[get(type(copy))]
    pub(crate) override_denied: bool,
    /// `true` when evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`BlueGreenEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BlueGreenStats {
    /// Total requests evaluated by [`BlueGreenEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses processed by [`BlueGreenEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Requests routed to the Blue slot.
    #[get(type(copy))]
    pub(crate) routed_blue: u64,
    /// Requests routed to the Green slot.
    #[get(type(copy))]
    pub(crate) routed_green: u64,
    /// Requests directed to the standby slot via gradual ramp bucketing.
    #[get(type(copy))]
    pub(crate) ramp_routed: u64,
    /// Requests routed via authorized `X-Deployment-Slot` header overrides.
    #[get(type(copy))]
    pub(crate) override_header_hits: u64,
    /// Requests routed via authorized preview cookie overrides.
    #[get(type(copy))]
    pub(crate) override_cookie_hits: u64,
    /// Unauthorized preview override attempts ignored by CIDR/token policy.
    #[get(type(copy))]
    pub(crate) override_denied: u64,
    /// Requests matched by a per-route slot pin rule.
    #[get(type(copy))]
    pub(crate) route_pin_hits: u64,
    /// Requests bypassed via disabled state, exempt route, or manual bypass.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Requests evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Sticky `Set-Cookie` headers emitted on outgoing responses.
    #[get(type(copy))]
    pub(crate) sticky_cookies_emitted: u64,
    /// Outgoing `5xx` responses observed by the response middleware.
    #[get(type(copy))]
    pub(crate) responses_5xx: u64,
    /// Manual cutovers executed.
    #[get(type(copy))]
    pub(crate) manual_cutovers: u64,
    /// Manual rollbacks executed.
    #[get(type(copy))]
    pub(crate) manual_rollbacks: u64,
    /// Automatic `5xx` error-rate rollbacks triggered.
    #[get(type(copy))]
    pub(crate) auto_rollbacks: u64,
    /// Currently active deployment slot.
    #[get(type(copy))]
    pub(crate) active_slot: DeploymentSlot,
    /// Current gradual ramp weight in basis points (`0..=10_000`).
    #[get(type(copy))]
    pub(crate) ramp_bps: u16,
    /// Current monotonic cutover epoch.
    #[get(type(copy))]
    pub(crate) epoch: u64,
}

/// Thread-safe cloneable handle to a compiled [`BlueGreenEngine`].
#[derive(Clone)]
pub struct BlueGreenEngine {
    /// Shared compiled immutable routing configuration, lock-free atomic state, and 32-stripe telemetry.
    pub(crate) inner: Arc<BlueGreenEngineInner>,
}

/// Process-wide lifecycle facade and [`Context`] helper namespace for `hyperlane-plugin-blue-green`.
pub struct BlueGreenPlugin;

/// Process-wide cutover and rollback controller operating on the initialized global [`BlueGreenEngine`].
pub struct BlueGreenController;

/// Opt-in request middleware [`ServerHook`] registered at reserved priority `-176`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-176)]
pub struct BlueGreenRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at reserved priority `-84`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-84)]
pub struct BlueGreenResponseHook;

/// Cache-line-aligned lock-free atomic deployment state.
#[repr(align(128))]
pub(crate) struct BlueGreenAtomicState {
    /// Active deployment slot (`0` = Blue, `1` = Green).
    pub(crate) active_slot: AtomicU8,
    /// Monotonic transition epoch counter.
    pub(crate) epoch: AtomicU64,
    /// Gradual ramp/drain weight in basis points (`0..=10_000`) routed to standby.
    pub(crate) ramp_bps: AtomicU16,
    /// Monotonic milliseconds elapsed since `origin` at the last cutover/rollback (`0` = none yet).
    pub(crate) last_switch_ms: AtomicU64,
    /// Manual cutover counter.
    pub(crate) manual_cutovers: AtomicU64,
    /// Manual rollback counter.
    pub(crate) manual_rollbacks: AtomicU64,
}

/// Cache-line-aligned lock-free rolling-window `5xx` error-rate monitor for automatic rollback.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ErrorWindowState {
    /// Active time-bucket window ID (`elapsed_ms / error_window_ms`).
    pub(crate) window_id: AtomicU64,
    /// Total observed responses in the current window.
    pub(crate) total_responses: AtomicU64,
    /// Observed `5xx` responses in the current window.
    pub(crate) error_5xx_count: AtomicU64,
    /// Total automatic rollbacks triggered across engine lifetime.
    pub(crate) auto_rollbacks: AtomicU64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct BlueGreenTelemetryStripe {
    /// Evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Processed responses.
    pub(crate) total_responses: AtomicU64,
    /// Requests routed to Blue.
    pub(crate) routed_blue: AtomicU64,
    /// Requests routed to Green.
    pub(crate) routed_green: AtomicU64,
    /// Requests routed via gradual ramp.
    pub(crate) ramp_routed: AtomicU64,
    /// Authorized override header hits.
    pub(crate) override_header_hits: AtomicU64,
    /// Authorized preview cookie hits.
    pub(crate) override_cookie_hits: AtomicU64,
    /// Unauthorized override attempts denied.
    pub(crate) override_denied: AtomicU64,
    /// Per-route pin rule hits.
    pub(crate) route_pin_hits: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Monitor-only evaluated requests.
    pub(crate) monitored: AtomicU64,
    /// Sticky `Set-Cookie` headers emitted.
    pub(crate) sticky_cookies_emitted: AtomicU64,
    /// Outgoing `5xx` responses observed.
    pub(crate) responses_5xx: AtomicU64,
}

/// Compiled O(1) DIR-16 IPv4 CIDR table with sorted `/17`–`/32` sub-interval buckets.
pub(crate) struct V4Dir16Table {
    /// Fast guard skipping table indexing when no IPv4 CIDRs are configured.
    pub(crate) has_entries: bool,
    /// 65,536-entry `/16` direct lookup table (`0` = miss, `1` = full match, `DIR16_INDIRECT_BIT | idx` = bucket).
    pub(crate) tbl16: Box<[u32; DIR16_TABLE_LEN]>,
    /// Disjoint sorted interval buckets for `/17`–`/32` prefixes.
    pub(crate) long_buckets: Box<[Box<[V4Interval]>]>,
}

/// Compiled sorted disjoint binary-search IPv6 CIDR table.
pub(crate) struct V6CidrTable {
    /// Merged sorted disjoint inclusive IPv6 address intervals.
    pub(crate) intervals: Box<[V6Interval]>,
}

/// Compiled per-route pin entry.
pub(crate) struct CompiledRouteRule {
    /// Normalized path or prefix.
    pub(crate) path: Box<str>,
    /// Pin or bypass policy.
    pub(crate) pin: RouteSlotPin,
}

/// Compiled per-route pin table accelerated by a 256-bit first-byte mask and 64-bit length mask.
pub(crate) struct CompiledRouteTable {
    /// Exact-path rules.
    pub(crate) exact: Box<[CompiledRouteRule]>,
    /// 64-bit length mask for exact rules (`bit (len & 63)`).
    pub(crate) exact_len_mask: u64,
    /// 256-bit first-byte prefilter mask (byte 1) for exact rules.
    pub(crate) exact_first_mask: ByteBitset256,
    /// Direct O(1) pin when `"/"` is registered in `exact`.
    pub(crate) exact_root_pin: Option<RouteSlotPin>,
    /// Longest-first segment-bounded prefix rules.
    pub(crate) prefixes: Box<[CompiledRouteRule]>,
    /// 256-bit first-byte prefilter mask (byte 1) for prefix rules.
    pub(crate) prefix_first_mask: ByteBitset256,
    /// Direct O(1) pin when `"/"` is registered in `prefixes`.
    pub(crate) prefix_root_pin: Option<RouteSlotPin>,
    /// `true` when at least one exact or prefix rule is registered.
    pub(crate) has_rules: bool,
}

/// Compiled immutable internals of [`BlueGreenEngine`].
pub(crate) struct BlueGreenEngineInner {
    /// Monotonic clock anchor for cooldowns and rolling error windows.
    pub(crate) origin: Instant,
    /// Lock-free atomic deployment state.
    pub(crate) state: BlueGreenAtomicState,
    /// Lock-free rolling 5xx error monitor.
    pub(crate) error_window: ErrorWindowState,
    /// Global enable flag.
    pub(crate) enabled: bool,
    /// Upstream pool name for Blue.
    pub(crate) blue_pool: Box<str>,
    /// Upstream pool name for Green.
    pub(crate) green_pool: Box<str>,
    /// Lowercased request override header name.
    pub(crate) override_header: Box<str>,
    /// Preview cookie name.
    pub(crate) preview_cookie: Box<str>,
    /// Whether override header is accepted.
    pub(crate) accept_override_header: bool,
    /// Whether preview cookie is accepted.
    pub(crate) accept_preview_cookie: bool,
    /// Whether public callers without CIDR/token may override slot.
    pub(crate) allow_public_overrides: bool,
    /// Lowercased preview token header name.
    pub(crate) preview_token_header: Box<str>,
    /// Optional shared secret bytes for preview token verification.
    pub(crate) preview_token: Option<Box<[u8]>>,
    /// Compiled O(1) DIR-16 IPv4 trusted CIDR table.
    pub(crate) v4_trusted: V4Dir16Table,
    /// Compiled sorted binary-search IPv6 trusted CIDR table.
    pub(crate) v6_trusted: V6CidrTable,
    /// Whether loopback peers are authorized for preview overrides.
    pub(crate) allow_loopback_overrides: bool,
    /// Lowercased sticky cohort header name.
    pub(crate) cohort_header: Box<str>,
    /// Optional sticky cohort cookie name.
    pub(crate) cohort_cookie: Option<Box<str>>,
    /// Pre-concatenated `<hash_seed>:` prefix bytes for single-shot `XxHash3_64` bucketing.
    pub(crate) hash_seed_prefix: Box<[u8]>,
    /// Fallback cohort key.
    pub(crate) fallback_cohort: Box<str>,
    /// Lowercased downstream target pool header name.
    pub(crate) target_pool_header: Box<str>,
    /// Lowercased downstream deployment color header name.
    pub(crate) deployment_color_header: Box<str>,
    /// Lowercased response served-by header name.
    pub(crate) served_by_header: Box<str>,
    /// Whether downstream request headers are injected.
    pub(crate) inject_downstream_headers: bool,
    /// Whether response `served_by_header` is emitted.
    pub(crate) emit_response_header: bool,
    /// Whether sticky `Set-Cookie` is emitted on responses.
    pub(crate) emit_sticky_cookie: bool,
    /// Precompiled zero-alloc `Set-Cookie` value for Blue.
    pub(crate) set_cookie_blue: Box<str>,
    /// Precompiled zero-alloc `Set-Cookie` value for Green.
    pub(crate) set_cookie_green: Box<str>,
    /// Whether `Vary` merging is enabled.
    pub(crate) emit_vary_header: bool,
    /// Precomputed `Vary` token list.
    pub(crate) vary_tokens: Box<[Box<str>]>,
    /// Precomputed joined `Vary` header value when no existing `Vary` is present.
    pub(crate) vary_joined: Box<str>,
    /// Minimum cooldown between consecutive cutover/rollback operations in milliseconds.
    pub(crate) min_cooldown_ms: u64,
    /// Automatic rolling-window `5xx` rollback toggle.
    pub(crate) auto_rollback_enabled: bool,
    /// Rolling window duration in milliseconds.
    pub(crate) error_window_ms: u64,
    /// Minimum responses before automatic rollback triggers.
    pub(crate) auto_rollback_min_samples: u64,
    /// `5xx` error-rate threshold in basis points.
    pub(crate) auto_rollback_error_bps: u16,
    /// Compiled per-route pin table.
    pub(crate) route_table: CompiledRouteTable,
    /// Dry-run audit mode toggle.
    pub(crate) monitor_only: bool,
    /// 64-bit length mask of watched inbound request header names for single-pass small-map scanning.
    pub(crate) watched_header_len_mask: u64,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: TelemetryStripeArray,
}
