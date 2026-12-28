use super::*;

/// Implements [`Display`] for [`CostAttributionError`].
impl Display for CostAttributionError {
    /// Formats the error as a human-readable diagnostic message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPathRule(rule) => write!(formatter, "{ERR_MSG_INVALID_PATH_RULE}{rule}"),
            Self::InvalidRouteTier(tier) => write!(formatter, "{ERR_MSG_INVALID_TIER}{tier}"),
            Self::InvalidMultiplier => formatter.write_str(ERR_MSG_INVALID_MULTIPLIER),
            Self::InvalidExtractorName(name) => {
                write!(formatter, "{ERR_MSG_INVALID_EXTRACTOR}{name}")
            }
            Self::InvalidTenantId(id) => write!(formatter, "{ERR_MSG_INVALID_TENANT_ID}{id}"),
            Self::InvalidBudgetRange => formatter.write_str(ERR_MSG_INVALID_BUDGET_RANGE),
            Self::InvalidRejectStatus(code) => {
                write!(formatter, "{ERR_MSG_INVALID_REJECT_STATUS}{code}")
            }
            Self::InvalidHeaderValue(val) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_VALUE}{val}")
            }
            Self::AlreadyInitialized => formatter.write_str(ERR_MSG_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`CostAttributionError`].
impl Error for CostAttributionError {}

/// Implements [`Default`] for [`TenantExtractor`].
impl Default for TenantExtractor {
    /// Returns the default tenant extractor reading the `x-tenant-id` request header.
    ///
    /// # Returns
    ///
    /// - `Self` - `TenantExtractor::Header("x-tenant-id")`.
    fn default() -> Self {
        Self::Header(DEFAULT_TENANT_HEADER.to_owned())
    }
}

/// Implements [`Default`] for [`StatusCostPolicy`].
impl Default for StatusCostPolicy {
    /// Returns the default FinOps status-class policy charging `2xx`/`3xx`/`4xx` at 100% and waiving `5xx`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default status cost weighting policy.
    fn default() -> Self {
        Self {
            class_2xx_bps: COST_BPS_SCALE,
            class_3xx_bps: COST_BPS_SCALE,
            class_4xx_bps: COST_BPS_SCALE,
            class_5xx_bps: 0,
        }
    }
}

/// Inherent implementation of [`StatusCostPolicy`].
impl StatusCostPolicy {
    /// Creates a policy charging only `2xx` responses at 100% and waiving `3xx`/`4xx`/`5xx`.
    ///
    /// # Returns
    ///
    /// - `Self` - `2xx`-only chargeback policy.
    #[inline]
    pub fn charge_2xx_only() -> Self {
        Self {
            class_2xx_bps: COST_BPS_SCALE,
            class_3xx_bps: 0,
            class_4xx_bps: 0,
            class_5xx_bps: 0,
        }
    }

    /// Creates a policy waiving both `4xx` client errors and `5xx` server errors while charging `2xx`/`3xx` at 100%.
    ///
    /// # Returns
    ///
    /// - `Self` - Error-waiving chargeback policy.
    #[inline]
    pub fn waive_errors() -> Self {
        Self {
            class_2xx_bps: COST_BPS_SCALE,
            class_3xx_bps: COST_BPS_SCALE,
            class_4xx_bps: 0,
            class_5xx_bps: 0,
        }
    }

    /// Creates a policy charging every HTTP status class at 100% (`10_000` bps).
    ///
    /// # Returns
    ///
    /// - `Self` - Flat full-charge policy.
    #[inline]
    pub fn charge_all() -> Self {
        Self {
            class_2xx_bps: COST_BPS_SCALE,
            class_3xx_bps: COST_BPS_SCALE,
            class_4xx_bps: COST_BPS_SCALE,
            class_5xx_bps: COST_BPS_SCALE,
        }
    }

    /// Resolves the basis-points weight applied to `status_code`.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP response status code.
    ///
    /// # Returns
    ///
    /// - `u64` - Configured basis-points charge weight (`10_000 = 100%`, `0 = waived`).
    #[inline]
    pub fn weight_for_status(&self, status_code: usize) -> u64 {
        if status_code >= 500 {
            self.get_class_5xx_bps()
        } else if status_code >= 400 {
            self.get_class_4xx_bps()
        } else if status_code >= 300 {
            self.get_class_3xx_bps()
        } else {
            self.get_class_2xx_bps()
        }
    }
}

/// Inherent implementation of [`CostRouteRule`].
impl CostRouteRule {
    /// Creates a segment-bounded route-prefix cost rule with a tier label and basis-points multiplier.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Leading-slash path prefix (for example `"/v1/inference"`).
    /// - `impl Into<String>` - Route cost tier label emitted in `X-Cost-Route-Tier`.
    /// - `u64` - Fixed-point basis-points multiplier (`10_000 = 1.00x`, `25_000 = 2.50x`).
    ///
    /// # Returns
    ///
    /// - `Self` - New route cost override rule.
    #[inline]
    pub fn new(prefix: impl Into<String>, tier: impl Into<String>, multiplier_bps: u64) -> Self {
        Self {
            prefix: prefix.into(),
            tier: tier.into(),
            multiplier_bps,
            base_request_units: None,
            ingress_units_per_kib: None,
            egress_units_per_kib: None,
            compute_units_per_ms: None,
        }
    }

    /// Overrides the per-request base micro-credit cost for matching routes.
    ///
    /// # Arguments
    ///
    /// - `u64` - Base micro-credits per request.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn with_base_request_units(&mut self, units: u64) -> &mut Self {
        let _: &mut Self = self.set_base_request_units(Some(units));
        self
    }

    /// Overrides the ingress KiB micro-credit cost for matching routes.
    ///
    /// # Arguments
    ///
    /// - `u64` - Micro-credits per incoming KiB.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn with_ingress_units_per_kib(&mut self, units: u64) -> &mut Self {
        let _: &mut Self = self.set_ingress_units_per_kib(Some(units));
        self
    }

    /// Overrides the egress KiB micro-credit cost for matching routes.
    ///
    /// # Arguments
    ///
    /// - `u64` - Micro-credits per outgoing KiB.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn with_egress_units_per_kib(&mut self, units: u64) -> &mut Self {
        let _: &mut Self = self.set_egress_units_per_kib(Some(units));
        self
    }

    /// Overrides the compute-ms micro-credit cost for matching routes.
    ///
    /// # Arguments
    ///
    /// - `u64` - Micro-credits per compute millisecond.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn with_compute_units_per_ms(&mut self, units: u64) -> &mut Self {
        let _: &mut Self = self.set_compute_units_per_ms(Some(units));
        self
    }
}

/// Inherent implementation of [`TenantBudgetRule`].
impl TenantBudgetRule {
    /// Creates a per-tenant soft and hard micro-credit budget override rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Validated tenant identifier.
    /// - `Option<u64>` - Optional soft warning threshold in micro-credits.
    /// - `Option<u64>` - Optional hard rejection ceiling in micro-credits.
    ///
    /// # Returns
    ///
    /// - `Self` - Per-tenant budget rule.
    #[inline]
    pub fn new(
        tenant: impl Into<String>,
        soft_budget_units: Option<u64>,
        hard_budget_units: Option<u64>,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            soft_budget_units,
            hard_budget_units,
        }
    }
}

/// Implements [`Default`] for [`CostAttributionConfig`].
impl Default for CostAttributionConfig {
    /// Returns the default configuration matching [`CostAttributionPreset::SaasApiTiered`].
    ///
    /// # Returns
    ///
    /// - `Self` - Balanced multi-tenant SaaS API metering configuration.
    fn default() -> Self {
        Self::from_preset(CostAttributionPreset::SaasApiTiered)
    }
}

/// Inherent implementation of [`CostAttributionConfig`].
impl CostAttributionConfig {
    /// Builds a configuration from one of the five enterprise FinOps [`CostAttributionPreset`] templates.
    ///
    /// # Arguments
    ///
    /// - `CostAttributionPreset` - Preset template identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated configuration ready for customization and compilation.
    pub fn from_preset(preset: CostAttributionPreset) -> Self {
        let mut base: Self = Self {
            enabled: true,
            tenant_extractor: TenantExtractor::default(),
            default_tenant: DEFAULT_TENANT_ID.to_owned(),
            default_tier: DEFAULT_ROUTE_TIER.to_owned(),
            base_request_units: SAAS_BASE_REQUEST_UNITS,
            ingress_units_per_kib: SAAS_INGRESS_UNITS_PER_KIB,
            egress_units_per_kib: SAAS_EGRESS_UNITS_PER_KIB,
            compute_units_per_ms: SAAS_COMPUTE_UNITS_PER_MS,
            status_policy: StatusCostPolicy::default(),
            soft_budget_units: None,
            hard_budget_units: None,
            tenant_budgets: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            route_rules: Vec::new(),
            monitor_only: false,
            emit_headers: true,
            reject_status: STATUS_PAYMENT_REQUIRED,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        };
        match preset {
            CostAttributionPreset::SaasApiTiered => {
                let mut search_rule: CostRouteRule =
                    CostRouteRule::new(PRESET_PREFIX_SEARCH, PRESET_TIER_SEARCH, 20_000);
                let _: &mut CostRouteRule = search_rule.with_compute_units_per_ms(15);
                let mut export_rule: CostRouteRule =
                    CostRouteRule::new(PRESET_PREFIX_EXPORT, PRESET_TIER_EXPORT, 30_000);
                let _: &mut CostRouteRule = export_rule.with_egress_units_per_kib(60);
                let _: &mut Self = base.add_route_rule(search_rule).add_route_rule(export_rule);
                base
            }
            CostAttributionPreset::EgressMeteredCdn => {
                let mut media_rule: CostRouteRule =
                    CostRouteRule::new(PRESET_PREFIX_MEDIA, PRESET_TIER_MEDIA, 15_000);
                let _: &mut CostRouteRule = media_rule.with_egress_units_per_kib(100);
                let _: &mut Self = base
                    .set_base_request_units(CDN_BASE_REQUEST_UNITS)
                    .set_ingress_units_per_kib(0)
                    .set_egress_units_per_kib(CDN_EGRESS_UNITS_PER_KIB)
                    .set_compute_units_per_ms(0)
                    .set_status_policy(StatusCostPolicy::waive_errors())
                    .add_route_rule(media_rule);
                base
            }
            CostAttributionPreset::ComputeHeavyAi => {
                let mut infer_rule: CostRouteRule =
                    CostRouteRule::new(PRESET_PREFIX_INFERENCE, PRESET_TIER_AI_INFERENCE, 25_000);
                let _: &mut CostRouteRule = infer_rule.with_compute_units_per_ms(250);
                let mut embed_rule: CostRouteRule =
                    CostRouteRule::new(PRESET_PREFIX_EMBEDDINGS, PRESET_TIER_AI_EMBEDDINGS, 15_000);
                let _: &mut CostRouteRule = embed_rule.with_compute_units_per_ms(120);
                let _: &mut Self = base
                    .set_tenant_extractor(TenantExtractor::Header(
                        DEFAULT_API_KEY_HEADER.to_owned(),
                    ))
                    .set_base_request_units(AI_BASE_REQUEST_UNITS)
                    .set_ingress_units_per_kib(AI_INGRESS_UNITS_PER_KIB)
                    .set_egress_units_per_kib(AI_EGRESS_UNITS_PER_KIB)
                    .set_compute_units_per_ms(AI_COMPUTE_UNITS_PER_MS)
                    .set_status_policy(StatusCostPolicy::charge_2xx_only())
                    .add_route_rule(infer_rule)
                    .add_route_rule(embed_rule);
                base
            }
            CostAttributionPreset::StrictPrepaidBudget => {
                let _: &mut Self = base
                    .set_soft_budget_units(Some(PREPAID_SOFT_BUDGET_UNITS))
                    .set_hard_budget_units(Some(PREPAID_HARD_BUDGET_UNITS))
                    .set_reject_status(STATUS_PAYMENT_REQUIRED);
                base
            }
            CostAttributionPreset::MonitorAudit => {
                let _: &mut Self = base
                    .set_soft_budget_units(Some(PREPAID_SOFT_BUDGET_UNITS))
                    .set_hard_budget_units(Some(PREPAID_HARD_BUDGET_UNITS))
                    .set_monitor_only(true);
                base
            }
        }
    }

    /// Builds the `SaasApiTiered` enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - SaaS API tiered configuration.
    #[inline]
    pub fn saas_api_tiered() -> Self {
        Self::from_preset(CostAttributionPreset::SaasApiTiered)
    }

    /// Builds the `EgressMeteredCdn` enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Egress-metered CDN configuration.
    #[inline]
    pub fn egress_metered_cdn() -> Self {
        Self::from_preset(CostAttributionPreset::EgressMeteredCdn)
    }

    /// Builds the `ComputeHeavyAi` enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Compute-heavy AI metering configuration.
    #[inline]
    pub fn compute_heavy_ai() -> Self {
        Self::from_preset(CostAttributionPreset::ComputeHeavyAi)
    }

    /// Builds the `StrictPrepaidBudget` enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict prepaid budget enforcement configuration.
    #[inline]
    pub fn strict_prepaid_budget() -> Self {
        Self::from_preset(CostAttributionPreset::StrictPrepaidBudget)
    }

    /// Builds the `MonitorAudit` enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Non-blocking monitor-only audit configuration.
    #[inline]
    pub fn monitor_audit() -> Self {
        Self::from_preset(CostAttributionPreset::MonitorAudit)
    }

    /// Appends an exact path excluded from cost metering and budget enforcement.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact leading-slash path.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn add_excluded_path(&mut self, path: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded path prefix excluded from cost metering and budget enforcement.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Leading-slash path prefix.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn add_excluded_prefix(&mut self, prefix: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Appends a segment-bounded per-prefix route cost override rule.
    ///
    /// # Arguments
    ///
    /// - `CostRouteRule` - Route cost override rule.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn add_route_rule(&mut self, rule: CostRouteRule) -> &mut Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Appends a per-tenant soft/hard micro-credit budget override rule.
    ///
    /// # Arguments
    ///
    /// - `TenantBudgetRule` - Per-tenant budget ceiling rule.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable builder reference.
    #[inline]
    pub fn add_tenant_budget(&mut self, rule: TenantBudgetRule) -> &mut Self {
        self.get_mut_tenant_budgets().push(rule);
        self
    }
}

/// Implements [`Default`] for [`TenantLedgerSlot`].
impl Default for TenantLedgerSlot {
    /// Creates an empty lock-free per-tenant ledger slot.
    ///
    /// # Returns
    ///
    /// - `Self` - Zero-initialized atomic tenant ledger slot.
    fn default() -> Self {
        Self {
            state: AtomicU8::new(SLOT_STATE_EMPTY),
            key_hash: AtomicU64::new(0),
            name_len: AtomicUsize::new(0),
            name_bytes: from_fn(|_: usize| AtomicU8::new(0)),
            total_units: AtomicU64::new(0),
            request_count: AtomicU64::new(0),
            ingress_bytes: AtomicU64::new(0),
            egress_bytes: AtomicU64::new(0),
            compute_ms_total: AtomicU64::new(0),
            rejected_count: AtomicU64::new(0),
            warning_count: AtomicU64::new(0),
        }
    }
}

/// Implements [`Default`] for [`TenantLedgerShard`].
impl Default for TenantLedgerShard {
    /// Creates an empty 16-slot cache-line-aligned per-tenant ledger shard.
    ///
    /// # Returns
    ///
    /// - `Self` - Zero-initialized atomic ledger shard.
    fn default() -> Self {
        Self {
            slots: from_fn(|_: usize| TenantLedgerSlot::default()),
            claim_lock: Mutex::new(()),
            overflow_units: AtomicU64::new(0),
            overflow_requests: AtomicU64::new(0),
        }
    }
}

/// Inherent implementation of [`PrefixMask256`].
impl PrefixMask256 {
    /// Sets the prefilter bit for `byte`.
    ///
    /// # Arguments
    ///
    /// - `u8` - First byte immediately after the leading `'/'` of a prefix rule.
    #[inline]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let offset: u32 = u32::from(byte & 63);
        bits[lane] |= 1u64 << offset;
    }

    /// Tests whether the prefilter bit for `byte` is set.
    ///
    /// # Arguments
    ///
    /// - `u8` - First byte immediately after the leading `'/'` of a request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one configured prefix starts with `/<byte>`.
    #[inline]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let offset: u32 = u32::from(byte & 63);
        ((bits[lane] >> offset) & 1) != 0
    }
}

/// Inherent implementation of [`ExactPathTable`].
impl ExactPathTable {
    /// Compiles a normalized list of exact paths into a linear scan or `HashSet` table.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Validated and normalized exact paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled exact path lookup table.
    pub(crate) fn compile(mut paths: Vec<String>) -> Self {
        paths.sort();
        paths.dedup();
        if paths.len() > EXACT_LINEAR_THRESHOLD {
            let hashed: HashSet<String> = paths.into_iter().collect();
            Self {
                flat: Vec::new(),
                hashed: Some(hashed),
            }
        } else {
            Self {
                flat: paths,
                hashed: None,
            }
        }
    }

    /// Reports whether `path` is present in this exact path table.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` on exact match.
    #[inline]
    pub(crate) fn contains(&self, path: &str) -> bool {
        let Self { flat, hashed } = self;
        if let Some(set) = hashed {
            return set.contains(path);
        }
        let path_bytes: &[u8] = path.as_bytes();
        for item in flat {
            if item.as_bytes() == path_bytes {
                return true;
            }
        }
        false
    }
}

/// Inherent implementation of [`PrefixExclusionTable`].
impl PrefixExclusionTable {
    /// Compiles normalized prefix exclusions with a 256-bit first-byte prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Validated and normalized path prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled prefix exclusion table.
    pub(crate) fn compile(raw_prefixes: Vec<String>) -> Self {
        let mut matches_root: bool = false;
        let mut first_byte_mask: PrefixMask256 = PrefixMask256::default();
        let mut prefixes: Vec<String> = Vec::new();
        for prefix in raw_prefixes {
            if prefix == ROOT_PATH {
                matches_root = true;
                continue;
            }
            first_byte_mask.insert(prefix.as_bytes()[1]);
            prefixes.push(prefix);
        }
        prefixes.sort_by(|a: &String, b: &String| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        prefixes.dedup();
        Self {
            first_byte_mask,
            prefixes,
            matches_root,
        }
    }

    /// Reports whether `path` matches any configured segment-bounded exclusion prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    pub(crate) fn matches(&self, path: &str) -> bool {
        let Self {
            first_byte_mask,
            prefixes,
            matches_root,
        } = self;
        if *matches_root {
            return true;
        }
        if prefixes.is_empty() {
            return false;
        }
        let Some(&first_byte) = path.as_bytes().get(1) else {
            return false;
        };
        if !first_byte_mask.contains(first_byte) {
            return false;
        }
        for prefix in prefixes {
            if path_matches_segment_prefix(path, prefix) {
                return true;
            }
        }
        false
    }
}

/// Inherent implementation of [`CompiledRouteRuleTable`].
impl CompiledRouteRuleTable {
    /// Compiles validated route-prefix cost rules ordered longest-prefix-first with a 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `Vec<CompiledCostRouteRule>` - Validated compiled route cost rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled route cost rule table.
    pub(crate) fn compile(mut rules: Vec<CompiledCostRouteRule>) -> Self {
        rules.sort_by(|a: &CompiledCostRouteRule, b: &CompiledCostRouteRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        let mut first_byte_mask: PrefixMask256 = PrefixMask256::default();
        let mut root_rule_index: Option<usize> = None;
        for (idx, rule) in rules.iter().enumerate() {
            if rule.prefix == ROOT_PATH {
                if root_rule_index.is_none() {
                    root_rule_index = Some(idx);
                }
            } else {
                first_byte_mask.insert(rule.prefix.as_bytes()[1]);
            }
        }
        Self {
            first_byte_mask,
            rules,
            root_rule_index,
        }
    }

    /// Finds the index of the longest matching segment-bounded route cost rule for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched rule index in `self.rules`, if any.
    #[inline]
    pub(crate) fn match_index(&self, path: &str) -> Option<usize> {
        let Self {
            first_byte_mask,
            rules,
            root_rule_index,
        } = self;
        if rules.is_empty() {
            return None;
        }
        if let Some(&first_byte) = path.as_bytes().get(1)
            && first_byte_mask.contains(first_byte)
        {
            for (idx, rule) in rules.iter().enumerate() {
                if rule.prefix != ROOT_PATH && path_matches_segment_prefix(path, &rule.prefix) {
                    return Some(idx);
                }
            }
        }
        *root_rule_index
    }
}

/// Inherent implementation of [`CostAttributionEngineInner`].
impl CostAttributionEngineInner {
    /// Extracts and validates the tenant identifier (inline, zero heap alloc) and accounted ingress bytes in a single header pass.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `([u8; MAX_TENANT_ID_LEN], u8, u64, bool, u64)` - `(tenant_buf, tenant_len, tenant_hash, used_fallback, ingress_bytes)`.
    #[inline]
    pub(crate) fn resolve_tenant_and_ingress(
        &self,
        ctx: &Context,
    ) -> ([u8; MAX_TENANT_ID_LEN], u8, u64, bool, u64) {
        let Self {
            tenant_extractor,
            default_tenant,
            default_tenant_hash,
            ..
        } = self;
        let headers: &RequestHeaders = ctx.get_request().get_headers();
        let body_len: usize = ctx.get_request().get_body().len();
        let (candidate, ingress_bytes): (Option<&str>, u64) = match tenant_extractor.kind {
            0 => extract_tenant_header_and_ingress(headers, &tenant_extractor.name, body_len),
            1 => (
                extract_cookie_value(headers, &tenant_extractor.name),
                extract_request_ingress_bytes(headers, body_len),
            ),
            _ => (
                extract_path_segment(ctx.get_request().get_path(), tenant_extractor.segment_index),
                extract_request_ingress_bytes(headers, body_len),
            ),
        };
        if let Some(raw) = candidate
            && validate_tenant_id(raw.as_bytes())
        {
            let hash: u64 = fnv1a_hash(raw.as_bytes());
            let (buf, len): ([u8; MAX_TENANT_ID_LEN], u8) = pack_tenant_inline(raw.as_bytes());
            return (buf, len, hash, false, ingress_bytes);
        }
        let (buf, len): ([u8; MAX_TENANT_ID_LEN], u8) =
            pack_tenant_inline(default_tenant.as_bytes());
        (buf, len, *default_tenant_hash, true, ingress_bytes)
    }

    /// Resolves effective soft and hard budget ceilings for `tenant`, skipping hash lookup when no overrides exist.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier.
    ///
    /// # Returns
    ///
    /// - `ResolvedTenantBudget` - `(soft_budget_units, hard_budget_units)`.
    #[inline]
    pub(crate) fn resolve_budget(&self, tenant: &str) -> ResolvedTenantBudget {
        let Self {
            soft_budget_units,
            hard_budget_units,
            tenant_budgets,
            ..
        } = self;
        if !tenant_budgets.is_empty()
            && let Some(&override_budget) = tenant_budgets.get(tenant)
        {
            return override_budget;
        }
        (*soft_budget_units, *hard_budget_units)
    }

    /// Resolves effective cost weights and multiplier for a matched route rule index or defaults.
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Matched rule index from [`CompiledRouteRuleTable::match_index`].
    ///
    /// # Returns
    ///
    /// - `ResolvedCostRates` - `(rule_idx, multiplier_bps, base_units, ingress_per_kib, egress_per_kib, compute_per_ms)`.
    #[inline]
    pub(crate) fn resolve_rates(&self, rule_idx: Option<usize>) -> ResolvedCostRates {
        let Self {
            base_request_units,
            ingress_units_per_kib,
            egress_units_per_kib,
            compute_units_per_ms,
            route_rules,
            ..
        } = self;
        if let Some(idx) = rule_idx {
            let rule: &CompiledCostRouteRule = &route_rules.rules[idx];
            return (
                Some(idx),
                rule.multiplier_bps,
                rule.base_request_units,
                rule.ingress_units_per_kib,
                rule.egress_units_per_kib,
                rule.compute_units_per_ms,
            );
        }
        (
            None,
            COST_BPS_SCALE,
            *base_request_units,
            *ingress_units_per_kib,
            *egress_units_per_kib,
            *compute_units_per_ms,
        )
    }

    /// Returns the route tier label for `rule_idx`, or `default_tier`.
    ///
    /// # Arguments
    ///
    /// - `Option<usize>` - Matched route rule index.
    ///
    /// # Returns
    ///
    /// - `&str` - Route tier label slice.
    #[inline]
    pub(crate) fn tier_label(&self, rule_idx: Option<usize>) -> &str {
        let Self {
            default_tier,
            route_rules,
            ..
        } = self;
        if let Some(idx) = rule_idx {
            return route_rules.rules[idx].tier.as_str();
        }
        default_tier.as_str()
    }

    /// Finds an existing active lock-free ledger slot for `(tenant, hash)` without claiming a new slot.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier.
    /// - `u64` - Pre-computed FNV-1a hash of `tenant`.
    ///
    /// # Returns
    ///
    /// - `Option<&TenantLedgerSlot>` - Active ledger slot if present.
    #[inline]
    pub(crate) fn find_ledger_slot(&self, tenant: &str, hash: u64) -> Option<&TenantLedgerSlot> {
        let Self { ledger_shards, .. } = self;
        let shard_idx: usize = (hash as usize) & LEDGER_SHARD_MASK;
        let shard: &TenantLedgerShard = &ledger_shards[shard_idx];
        let start: usize = ((hash >> 6) as usize) & LEDGER_SLOT_MASK;
        let tenant_bytes: &[u8] = tenant.as_bytes();
        let mut probe: usize = 0;
        while probe < LEDGER_SLOTS_PER_SHARD {
            let slot: &TenantLedgerSlot = &shard.slots[(start + probe) & LEDGER_SLOT_MASK];
            if slot.state.load(Ordering::Acquire) == SLOT_STATE_EMPTY {
                return None;
            }
            if slot_matches_tenant(slot, hash, tenant_bytes) {
                return Some(slot);
            }
            probe += 1;
        }
        None
    }

    /// Cold-path serialized slot claim executed only on the first request ever seen for a new tenant.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier (`1..=64` ASCII bytes).
    /// - `u64` - Pre-computed FNV-1a hash of `tenant`.
    ///
    /// # Returns
    ///
    /// - `Option<&TenantLedgerSlot>` - Claimed or concurrently inserted slot, or `None` if all 16 shard slots are occupied.
    pub(crate) fn claim_ledger_slot_locked(
        &self,
        tenant: &str,
        hash: u64,
    ) -> Option<&TenantLedgerSlot> {
        let Self { ledger_shards, .. } = self;
        let shard_idx: usize = (hash as usize) & LEDGER_SHARD_MASK;
        let shard: &TenantLedgerShard = &ledger_shards[shard_idx];
        let _guard: MutexGuard<'_, ()> = shard
            .claim_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let start: usize = ((hash >> 6) as usize) & LEDGER_SLOT_MASK;
        let tenant_bytes: &[u8] = tenant.as_bytes();
        let mut probe: usize = 0;
        while probe < LEDGER_SLOTS_PER_SHARD {
            let slot: &TenantLedgerSlot = &shard.slots[(start + probe) & LEDGER_SLOT_MASK];
            if slot.state.load(Ordering::Acquire) == SLOT_STATE_EMPTY {
                slot.key_hash.store(hash, Ordering::Relaxed);
                slot.name_len.store(tenant_bytes.len(), Ordering::Relaxed);
                let mut idx: usize = 0;
                while idx < tenant_bytes.len() {
                    slot.name_bytes[idx].store(tenant_bytes[idx], Ordering::Relaxed);
                    idx += 1;
                }
                slot.state.store(SLOT_STATE_ACTIVE, Ordering::Release);
                return Some(slot);
            }
            if slot_matches_tenant(slot, hash, tenant_bytes) {
                return Some(slot);
            }
            probe += 1;
        }
        None
    }

    /// Finds an existing tenant ledger slot lock-free, falling back to a per-shard cold claim for new tenants.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier (`1..=64` ASCII bytes).
    /// - `u64` - Pre-computed FNV-1a hash of `tenant`.
    ///
    /// # Returns
    ///
    /// - `Option<&TenantLedgerSlot>` - Existing or newly claimed slot, or `None` if all 16 shard slots are occupied.
    #[inline]
    pub(crate) fn find_or_claim_ledger_slot(
        &self,
        tenant: &str,
        hash: u64,
    ) -> Option<&TenantLedgerSlot> {
        if let Some(existing) = self.find_ledger_slot(tenant, hash) {
            return Some(existing);
        }
        self.claim_ledger_slot_locked(tenant, hash)
    }

    /// Reads the current cumulative ledger micro-credit total for `(tenant, hash)` lock-free.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier.
    /// - `u64` - Pre-computed FNV-1a hash of `tenant`.
    ///
    /// # Returns
    ///
    /// - `u64` - Current cumulative micro-credits (`0` if tenant has no slot yet).
    #[inline]
    pub(crate) fn current_tenant_total(&self, tenant: &str, hash: u64) -> u64 {
        match self.find_ledger_slot(tenant, hash) {
            Some(slot) => slot.total_units.load(Ordering::Relaxed),
            None => 0,
        }
    }

    /// Records a hard-budget rejection event in the tenant's ledger slot lock-free.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier.
    /// - `u64` - Pre-computed FNV-1a hash of `tenant`.
    #[inline]
    pub(crate) fn record_tenant_rejection(&self, tenant: &str, hash: u64) {
        if let Some(slot) = self.find_or_claim_ledger_slot(tenant, hash) {
            slot.rejected_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Atomically charges metered request cost in a single shard probe and returns `(new_total, soft_warned)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated tenant identifier.
    /// - `u64` - Pre-computed FNV-1a hash of `tenant`.
    /// - `(u64, u64, u64, u64)` - `(cost_units, ingress_bytes, egress_bytes, compute_ms)`.
    /// - `Option<u64>` - Active soft budget warning threshold.
    /// - `&CostAttributionTelemetryStripe` - Calling thread's telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `(u64, bool)` - `(new_total_units, soft_budget_warned)`.
    #[inline]
    pub(crate) fn charge_tenant_ledger_single_probe(
        &self,
        tenant: &str,
        hash: u64,
        metrics: (u64, u64, u64, u64),
        soft_budget_units: Option<u64>,
        stripe: &CostAttributionTelemetryStripe,
    ) -> (u64, bool) {
        let (cost_units, ingress_bytes, egress_bytes, compute_ms): (u64, u64, u64, u64) = metrics;
        if let Some(slot) = self.find_or_claim_ledger_slot(tenant, hash) {
            let prev: u64 = slot.total_units.fetch_add(cost_units, Ordering::Relaxed);
            let new_total: u64 = prev.saturating_add(cost_units);
            let warned: bool = soft_budget_units.is_some_and(|soft: u64| new_total >= soft);
            slot.request_count.fetch_add(1, Ordering::Relaxed);
            if ingress_bytes > 0 {
                slot.ingress_bytes
                    .fetch_add(ingress_bytes, Ordering::Relaxed);
            }
            if egress_bytes > 0 {
                slot.egress_bytes.fetch_add(egress_bytes, Ordering::Relaxed);
            }
            if compute_ms > 0 {
                slot.compute_ms_total
                    .fetch_add(compute_ms, Ordering::Relaxed);
            }
            if warned {
                slot.warning_count.fetch_add(1, Ordering::Relaxed);
            }
            return (new_total, warned);
        }
        let Self { ledger_shards, .. } = self;
        let shard_idx: usize = (hash as usize) & LEDGER_SHARD_MASK;
        let shard: &TenantLedgerShard = &ledger_shards[shard_idx];
        let prev: u64 = shard
            .overflow_units
            .fetch_add(cost_units, Ordering::Relaxed);
        shard.overflow_requests.fetch_add(1, Ordering::Relaxed);
        stripe
            .ledger_overflow_events
            .fetch_add(1, Ordering::Relaxed);
        let new_total: u64 = prev.saturating_add(cost_units);
        let warned: bool = soft_budget_units.is_some_and(|soft: u64| new_total >= soft);
        (new_total, warned)
    }

    /// Stamps FinOps chargeback headers onto `response` using batch insertion on empty maps or single-pass compact scans.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    /// - `u64` - Request micro-credits charged.
    /// - `u64` - Cumulative tenant micro-credits.
    /// - `&str` - Route tier label slice.
    /// - `Option<&str>` - Optional `X-Cost-Budget-Warning` value.
    /// - `&CostAttributionTelemetryStripe` - Calling thread's telemetry stripe.
    #[inline]
    pub(crate) fn stamp_response_headers_fast(
        &self,
        response: &mut Response,
        request_cost_units: u64,
        tenant_total_units: u64,
        route_tier: &str,
        warning_opt: Option<&str>,
        stripe: &CostAttributionTelemetryStripe,
    ) {
        let Self { emit_headers, .. } = self;
        if !*emit_headers {
            return;
        }
        let mut cost_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let cost_str: &str = format_u64_stack(request_cost_units, &mut cost_buf);
        let mut total_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let total_str: &str = format_u64_stack(tenant_total_units, &mut total_buf);
        if response.get_headers().is_empty() {
            let headers: &mut ResponseHeaders = response.get_mut_headers();
            let batch_len: usize = if warning_opt.is_some() { 4 } else { 3 };
            headers.reserve(batch_len);
            let mut dq0: VecDeque<String> = VecDeque::with_capacity(1);
            dq0.push_back(cost_str.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_REQUEST_COST_UNITS.to_owned(), dq0);
            let mut dq1: VecDeque<String> = VecDeque::with_capacity(1);
            dq1.push_back(total_str.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_TENANT_COST_TOTAL.to_owned(), dq1);
            let mut dq2: VecDeque<String> = VecDeque::with_capacity(1);
            dq2.push_back(route_tier.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_COST_ROUTE_TIER.to_owned(), dq2);
            if let Some(warn_val) = warning_opt {
                let mut dq3: VecDeque<String> = VecDeque::with_capacity(1);
                dq3.push_back(warn_val.to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_COST_BUDGET_WARNING.to_owned(), dq3);
            }
            stripe.headers_written.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut found_mask: u8 = 0;
            for (name, values) in headers.iter_mut() {
                let nlen: usize = name.len();
                let replacement: Option<(u8, &str)> = if nlen == HEADER_REQUEST_COST_UNITS.len()
                    && (name.as_str() == HEADER_REQUEST_COST_UNITS
                        || name.eq_ignore_ascii_case(HEADER_REQUEST_COST_UNITS))
                {
                    Some((1, cost_str))
                } else if nlen == HEADER_TENANT_COST_TOTAL.len()
                    && (name.as_str() == HEADER_TENANT_COST_TOTAL
                        || name.eq_ignore_ascii_case(HEADER_TENANT_COST_TOTAL))
                {
                    Some((2, total_str))
                } else if nlen == HEADER_COST_ROUTE_TIER.len()
                    && (name.as_str() == HEADER_COST_ROUTE_TIER
                        || name.eq_ignore_ascii_case(HEADER_COST_ROUTE_TIER))
                {
                    Some((4, route_tier))
                } else if let Some(warn_val) = warning_opt
                    && nlen == HEADER_COST_BUDGET_WARNING.len()
                    && (name.as_str() == HEADER_COST_BUDGET_WARNING
                        || name.eq_ignore_ascii_case(HEADER_COST_BUDGET_WARNING))
                {
                    Some((8, warn_val))
                } else {
                    None
                };
                if let Some((bit, val)) = replacement {
                    found_mask |= bit;
                    if let Some(first) = values.front_mut() {
                        if first.as_str() != val {
                            first.clear();
                            first.push_str(val);
                        }
                        values.truncate(1);
                    } else {
                        values.push_back(val.to_owned());
                    }
                }
            }
            let missing_count: usize = usize::from((found_mask & 1) == 0)
                + usize::from((found_mask & 2) == 0)
                + usize::from((found_mask & 4) == 0)
                + usize::from((found_mask & 8) == 0 && warning_opt.is_some());
            if missing_count > 0 {
                headers.reserve(missing_count);
            }
            if (found_mask & 1) == 0 {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(cost_str.to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_REQUEST_COST_UNITS.to_owned(), dq);
            }
            if (found_mask & 2) == 0 {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(total_str.to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_TENANT_COST_TOTAL.to_owned(), dq);
            }
            if (found_mask & 4) == 0 {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(route_tier.to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_COST_ROUTE_TIER.to_owned(), dq);
            }
            if (found_mask & 8) == 0
                && let Some(warn_val) = warning_opt
            {
                let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
                dq.push_back(warn_val.to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_COST_BUDGET_WARNING.to_owned(), dq);
            }
            stripe.headers_written.fetch_add(1, Ordering::Relaxed);
            return;
        }
        set_response_header_case_insensitive(headers, HEADER_REQUEST_COST_UNITS, cost_str);
        set_response_header_case_insensitive(headers, HEADER_TENANT_COST_TOTAL, total_str);
        set_response_header_case_insensitive(headers, HEADER_COST_ROUTE_TIER, route_tier);
        if let Some(warn_val) = warning_opt {
            set_response_header_case_insensitive(headers, HEADER_COST_BUDGET_WARNING, warn_val);
        }
        stripe.headers_written.fetch_add(1, Ordering::Relaxed);
    }
}

/// Inherent implementation of [`CostAttributionEngine`].
impl CostAttributionEngine {
    /// Validates and compiles a [`CostAttributionConfig`] into an immutable lock-free engine.
    ///
    /// # Arguments
    ///
    /// - `CostAttributionConfig` - Declarative FinOps cost attribution configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, CostAttributionError>` - Compiled engine, or a validation error.
    pub fn new(config: CostAttributionConfig) -> Result<Self, CostAttributionError> {
        let default_tenant: String = config.get_default_tenant().trim().to_owned();
        if !validate_tenant_id(default_tenant.as_bytes()) {
            return Err(CostAttributionError::InvalidTenantId(
                config.get_default_tenant().clone(),
            ));
        }
        let default_tier: String = config.get_default_tier().trim().to_owned();
        if !is_valid_header_value(default_tier.as_bytes()) {
            return Err(CostAttributionError::InvalidRouteTier(
                config.get_default_tier().clone(),
            ));
        }
        let reject_status: usize = config.get_reject_status();
        if !(400..=599).contains(&reject_status) {
            return Err(CostAttributionError::InvalidRejectStatus(reject_status));
        }
        let reject_content_type: String = config.get_reject_content_type().trim().to_owned();
        if !is_valid_header_value(reject_content_type.as_bytes()) {
            return Err(CostAttributionError::InvalidHeaderValue(
                config.get_reject_content_type().clone(),
            ));
        }
        let soft_budget_units: Option<u64> = config.get_soft_budget_units();
        let hard_budget_units: Option<u64> = config.get_hard_budget_units();
        if let (Some(soft), Some(hard)) = (soft_budget_units, hard_budget_units)
            && soft > hard
        {
            return Err(CostAttributionError::InvalidBudgetRange);
        }
        let tenant_extractor: CompiledTenantExtractor = match config.get_tenant_extractor() {
            TenantExtractor::Header(name) => {
                let trimmed: &str = name.trim();
                if !is_valid_token_name(trimmed.as_bytes()) {
                    return Err(CostAttributionError::InvalidExtractorName(name.clone()));
                }
                CompiledTenantExtractor {
                    kind: 0,
                    name: trimmed.to_ascii_lowercase(),
                    segment_index: 0,
                }
            }
            TenantExtractor::Cookie(name) => {
                let trimmed: &str = name.trim();
                if !is_valid_token_name(trimmed.as_bytes()) {
                    return Err(CostAttributionError::InvalidExtractorName(name.clone()));
                }
                CompiledTenantExtractor {
                    kind: 1,
                    name: trimmed.to_owned(),
                    segment_index: 0,
                }
            }
            TenantExtractor::PathSegment(idx) => CompiledTenantExtractor {
                kind: 2,
                name: String::new(),
                segment_index: *idx,
            },
        };
        let mut tenant_budgets: HashMap<String, ResolvedTenantBudget> =
            HashMap::with_capacity(config.get_tenant_budgets().len());
        for rule in config.get_tenant_budgets() {
            let tenant: String = rule.get_tenant().trim().to_owned();
            if !validate_tenant_id(tenant.as_bytes()) {
                return Err(CostAttributionError::InvalidTenantId(
                    rule.get_tenant().clone(),
                ));
            }
            let rule_soft: Option<u64> = rule.get_soft_budget_units();
            let rule_hard: Option<u64> = rule.get_hard_budget_units();
            if let (Some(soft), Some(hard)) = (rule_soft, rule_hard)
                && soft > hard
            {
                return Err(CostAttributionError::InvalidBudgetRange);
            }
            let _: Option<ResolvedTenantBudget> =
                tenant_budgets.insert(tenant, (rule_soft, rule_hard));
        }
        let mut norm_excluded_paths: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            norm_excluded_paths.push(normalize_path_rule(raw)?);
        }
        let mut norm_excluded_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            norm_excluded_prefixes.push(normalize_path_rule(raw)?);
        }
        let mut compiled_rules: Vec<CompiledCostRouteRule> =
            Vec::with_capacity(config.get_route_rules().len());
        for rule in config.get_route_rules() {
            let prefix: String = normalize_path_rule(rule.get_prefix())?;
            let tier: String = rule.get_tier().trim().to_owned();
            if !is_valid_header_value(tier.as_bytes()) {
                return Err(CostAttributionError::InvalidRouteTier(
                    rule.get_tier().clone(),
                ));
            }
            if rule.get_multiplier_bps() == 0 {
                return Err(CostAttributionError::InvalidMultiplier);
            }
            compiled_rules.push(CompiledCostRouteRule {
                prefix,
                tier,
                multiplier_bps: rule.get_multiplier_bps(),
                base_request_units: rule
                    .get_base_request_units()
                    .unwrap_or_else(|| config.get_base_request_units()),
                ingress_units_per_kib: rule
                    .get_ingress_units_per_kib()
                    .unwrap_or_else(|| config.get_ingress_units_per_kib()),
                egress_units_per_kib: rule
                    .get_egress_units_per_kib()
                    .unwrap_or_else(|| config.get_egress_units_per_kib()),
                compute_units_per_ms: rule
                    .get_compute_units_per_ms()
                    .unwrap_or_else(|| config.get_compute_units_per_ms()),
            });
        }
        let reject_body: Vec<u8> = config.get_reject_body().as_bytes().to_vec();
        let emit_headers: bool = config.get_emit_headers();
        let frozen_reject_h1_full: Vec<u8> = build_frozen_reject_wire(
            reject_status,
            &reject_content_type,
            &reject_body,
            emit_headers,
            false,
        );
        let frozen_reject_h1_head: Vec<u8> = build_frozen_reject_wire(
            reject_status,
            &reject_content_type,
            &reject_body,
            emit_headers,
            true,
        );
        let default_tenant_hash: u64 = fnv1a_hash(default_tenant.as_bytes());
        let ledger_shards: Box<LedgerShardArray> =
            Box::new(from_fn(|_: usize| TenantLedgerShard::default()));
        let inner: CostAttributionEngineInner = CostAttributionEngineInner {
            enabled: config.get_enabled(),
            tenant_extractor,
            default_tenant,
            default_tenant_hash,
            default_tier,
            base_request_units: config.get_base_request_units(),
            ingress_units_per_kib: config.get_ingress_units_per_kib(),
            egress_units_per_kib: config.get_egress_units_per_kib(),
            compute_units_per_ms: config.get_compute_units_per_ms(),
            status_policy: config.get_status_policy(),
            soft_budget_units,
            hard_budget_units,
            tenant_budgets,
            excluded_paths: ExactPathTable::compile(norm_excluded_paths),
            excluded_prefixes: PrefixExclusionTable::compile(norm_excluded_prefixes),
            route_rules: CompiledRouteRuleTable::compile(compiled_rules),
            monitor_only: config.get_monitor_only(),
            emit_headers,
            reject_status,
            reject_content_type,
            reject_body,
            frozen_reject_h1_full,
            frozen_reject_h1_head,
            ledger_shards,
            telemetry: from_fn(|_: usize| CostAttributionTelemetryStripe::default()),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Zero-clone internal request ingress evaluation writing directly into `ctx`'s keep-alive slots.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when hard budget enforcement rejects the request.
    #[inline]
    pub(crate) fn evaluate_request_in_place(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &CostAttributionTelemetryStripe = &inner.telemetry[telemetry_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
            write_summary_fields_in_place(
                ctx,
                "",
                inner.default_tier.as_str(),
                CostAttributionDecision::AllowDisabled,
                (0, 0, 0, 0, 0, COST_BPS_SCALE),
                (false, false, false, false),
            );
            return false;
        }
        if let Some(existing) = find_summary_ref(ctx)
            && existing.get_bypassed()
        {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            write_summary_fields_in_place(
                ctx,
                "",
                inner.default_tier.as_str(),
                CostAttributionDecision::AllowBypassed,
                (0, 0, 0, 0, 0, COST_BPS_SCALE),
                (false, false, false, true),
            );
            set_request_cost_state(
                ctx,
                RequestCostState {
                    active: true,
                    started_at: Instant::now(),
                    tenant_buf: [0u8; MAX_TENANT_ID_LEN],
                    tenant_len: 0,
                    tenant_hash: 0,
                    ingress_bytes: 0,
                    matched_rule_index: None,
                    soft_budget_units: None,
                    hard_budget_units: None,
                    bypassed: true,
                    rejected_on_ingress: false,
                    monitored_hard_exceeded: false,
                },
            );
            return false;
        }
        let path: &str = ctx.get_request().get_path();
        if inner.excluded_paths.contains(path) || inner.excluded_prefixes.matches(path) {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            write_summary_fields_in_place(
                ctx,
                "",
                inner.default_tier.as_str(),
                CostAttributionDecision::AllowExcludedPath,
                (0, 0, 0, 0, 0, COST_BPS_SCALE),
                (false, false, false, false),
            );
            set_request_cost_state(
                ctx,
                RequestCostState {
                    active: true,
                    started_at: Instant::now(),
                    tenant_buf: [0u8; MAX_TENANT_ID_LEN],
                    tenant_len: 0,
                    tenant_hash: 0,
                    ingress_bytes: 0,
                    matched_rule_index: None,
                    soft_budget_units: None,
                    hard_budget_units: None,
                    bypassed: true,
                    rejected_on_ingress: false,
                    monitored_hard_exceeded: false,
                },
            );
            return false;
        }
        let (tenant_buf, tenant_len, tenant_hash, used_fallback, ingress_bytes): (
            [u8; MAX_TENANT_ID_LEN],
            u8,
            u64,
            bool,
            u64,
        ) = inner.resolve_tenant_and_ingress(ctx);
        if used_fallback {
            stripe.fallback_tenant_count.fetch_add(1, Ordering::Relaxed);
        }
        let matched_rule_index: Option<usize> = inner.route_rules.match_index(path);
        let tier: &str = inner.tier_label(matched_rule_index);
        let tenant_slice: &str =
            // SAFETY: `tenant_buf[..tenant_len]` was written from validated ASCII bytes.
            unsafe { from_utf8_unchecked(&tenant_buf[..usize::from(tenant_len)]) };
        let (soft_budget_units, hard_budget_units): ResolvedTenantBudget =
            inner.resolve_budget(tenant_slice);
        let current_total: u64 = if soft_budget_units.is_some() || hard_budget_units.is_some() {
            inner.current_tenant_total(tenant_slice, tenant_hash)
        } else {
            0
        };
        let hard_exceeded: bool = hard_budget_units.is_some_and(|hard: u64| current_total >= hard);
        if hard_exceeded {
            if inner.monitor_only {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
                write_summary_fields_in_place(
                    ctx,
                    tenant_slice,
                    tier,
                    CostAttributionDecision::MonitoredHardExceeded,
                    (0, current_total, ingress_bytes, 0, 0, COST_BPS_SCALE),
                    (true, false, true, false),
                );
                set_request_cost_state(
                    ctx,
                    RequestCostState {
                        active: true,
                        started_at: Instant::now(),
                        tenant_buf,
                        tenant_len,
                        tenant_hash,
                        ingress_bytes,
                        matched_rule_index,
                        soft_budget_units,
                        hard_budget_units,
                        bypassed: false,
                        rejected_on_ingress: false,
                        monitored_hard_exceeded: true,
                    },
                );
                return false;
            }
            stripe.rejected_hard_budget.fetch_add(1, Ordering::Relaxed);
            inner.record_tenant_rejection(tenant_slice, tenant_hash);
            write_summary_fields_in_place(
                ctx,
                tenant_slice,
                tier,
                CostAttributionDecision::RejectedHardBudget,
                (0, current_total, ingress_bytes, 0, 0, COST_BPS_SCALE),
                (true, true, false, false),
            );
            set_request_cost_state(
                ctx,
                RequestCostState {
                    active: true,
                    started_at: Instant::now(),
                    tenant_buf,
                    tenant_len,
                    tenant_hash,
                    ingress_bytes,
                    matched_rule_index,
                    soft_budget_units,
                    hard_budget_units,
                    bypassed: false,
                    rejected_on_ingress: true,
                    monitored_hard_exceeded: false,
                },
            );
            return true;
        }
        let soft_warned: bool = soft_budget_units.is_some_and(|soft: u64| current_total >= soft);
        let decision: CostAttributionDecision = if soft_warned {
            CostAttributionDecision::MeteredSoftWarning
        } else {
            CostAttributionDecision::MeteredWithinBudget
        };
        write_summary_fields_in_place(
            ctx,
            tenant_slice,
            tier,
            decision,
            (0, current_total, ingress_bytes, 0, 0, COST_BPS_SCALE),
            (soft_warned, false, false, false),
        );
        set_request_cost_state(
            ctx,
            RequestCostState {
                active: true,
                started_at: Instant::now(),
                tenant_buf,
                tenant_len,
                tenant_hash,
                ingress_bytes,
                matched_rule_index,
                soft_budget_units,
                hard_budget_units,
                bypassed: false,
                rejected_on_ingress: false,
                monitored_hard_exceeded: false,
            },
        );
        false
    }

    /// Evaluates request ingress: extracts tenant, checks exclusions and hard budget ceiling,
    /// and stages per-request compute timing metadata on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `(CostAttributionSummary, bool)` - Initial summary and `true` when hard budget enforcement rejects the request.
    pub fn evaluate_request(&self, ctx: &mut Context) -> (CostAttributionSummary, bool) {
        let rejected: bool = self.evaluate_request_in_place(ctx);
        let summary: CostAttributionSummary = find_summary_ref(ctx).cloned().unwrap_or_default();
        (summary, rejected)
    }

    /// Zero-clone internal response egress metering updating `ctx`'s keep-alive slots and response headers in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<u64>` - Optional explicit compute duration in milliseconds.
    #[inline]
    pub(crate) fn evaluate_response_in_place(
        &self,
        ctx: &mut Context,
        explicit_compute_ms: Option<u64>,
    ) {
        let Self { inner } = self;
        let stripe: &CostAttributionTelemetryStripe = &inner.telemetry[telemetry_stripe_index()];
        stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            write_summary_fields_in_place(
                ctx,
                "",
                inner.default_tier.as_str(),
                CostAttributionDecision::AllowDisabled,
                (0, 0, 0, 0, 0, COST_BPS_SCALE),
                (false, false, false, false),
            );
            return;
        }
        let staged: RequestCostState = match take_request_cost_state(ctx) {
            Some(state) => state,
            None => {
                if let Some(existing) = find_summary_ref(ctx)
                    && existing.get_bypassed()
                {
                    return;
                }
                let path: &str = ctx.get_request().get_path();
                if inner.excluded_paths.contains(path) || inner.excluded_prefixes.matches(path) {
                    write_summary_fields_in_place(
                        ctx,
                        "",
                        inner.default_tier.as_str(),
                        CostAttributionDecision::AllowExcludedPath,
                        (0, 0, 0, 0, 0, COST_BPS_SCALE),
                        (false, false, false, false),
                    );
                    return;
                }
                let (tenant_buf, tenant_len, tenant_hash, used_fallback, ingress_bytes): (
                    [u8; MAX_TENANT_ID_LEN],
                    u8,
                    u64,
                    bool,
                    u64,
                ) = inner.resolve_tenant_and_ingress(ctx);
                if used_fallback {
                    stripe.fallback_tenant_count.fetch_add(1, Ordering::Relaxed);
                }
                let matched_rule_index: Option<usize> = inner.route_rules.match_index(path);
                let tenant_slice: &str =
                    // SAFETY: `tenant_buf[..tenant_len]` was written from validated ASCII bytes.
                    unsafe { from_utf8_unchecked(&tenant_buf[..usize::from(tenant_len)]) };
                let (soft_budget_units, hard_budget_units): ResolvedTenantBudget =
                    inner.resolve_budget(tenant_slice);
                RequestCostState {
                    active: true,
                    started_at: Instant::now(),
                    tenant_buf,
                    tenant_len,
                    tenant_hash,
                    ingress_bytes,
                    matched_rule_index,
                    soft_budget_units,
                    hard_budget_units,
                    bypassed: false,
                    rejected_on_ingress: false,
                    monitored_hard_exceeded: false,
                }
            }
        };
        if staged.bypassed || staged.rejected_on_ingress {
            return;
        }
        let egress_bytes: u64 = ctx.get_response().get_body().len() as u64;
        let compute_ms: u64 = explicit_compute_ms.unwrap_or_else(|| {
            staged
                .started_at
                .elapsed()
                .as_millis()
                .min(u128::from(u64::MAX)) as u64
        });
        let status_code: usize = ctx.get_response().get_status_code();
        let status_weight_bps: u64 = inner.status_policy.weight_for_status(status_code);
        let (
            rule_idx,
            multiplier_bps,
            base_units,
            ingress_per_kib,
            egress_per_kib,
            compute_per_ms,
        ): ResolvedCostRates = inner.resolve_rates(staged.matched_rule_index);
        let ingress_cost: u64 = ceil_kib(staged.ingress_bytes).saturating_mul(ingress_per_kib);
        let egress_cost: u64 = ceil_kib(egress_bytes).saturating_mul(egress_per_kib);
        let compute_cost: u64 = compute_ms.saturating_mul(compute_per_ms);
        let raw_units: u64 = base_units
            .saturating_add(ingress_cost)
            .saturating_add(egress_cost)
            .saturating_add(compute_cost);
        let route_weighted: u64 = scale_by_bps(raw_units, multiplier_bps);
        let final_cost_units: u64 = scale_by_bps(route_weighted, status_weight_bps);
        let tenant_slice: &str = state_tenant_str(&staged);
        let (new_total, soft_warned): (u64, bool) = inner.charge_tenant_ledger_single_probe(
            tenant_slice,
            staged.tenant_hash,
            (
                final_cost_units,
                staged.ingress_bytes,
                egress_bytes,
                compute_ms,
            ),
            staged.soft_budget_units,
            stripe,
        );
        stripe.metered_requests.fetch_add(1, Ordering::Relaxed);
        stripe
            .total_cost_units
            .fetch_add(final_cost_units, Ordering::Relaxed);
        if staged.ingress_bytes > 0 {
            stripe
                .total_ingress_bytes
                .fetch_add(staged.ingress_bytes, Ordering::Relaxed);
        }
        if egress_bytes > 0 {
            stripe
                .total_egress_bytes
                .fetch_add(egress_bytes, Ordering::Relaxed);
        }
        if compute_ms > 0 {
            stripe
                .total_compute_ms
                .fetch_add(compute_ms, Ordering::Relaxed);
        }
        let hard_reached: bool = staged
            .hard_budget_units
            .is_some_and(|hard: u64| new_total >= hard);
        let decision: CostAttributionDecision =
            if staged.monitored_hard_exceeded || (inner.monitor_only && hard_reached) {
                CostAttributionDecision::MonitoredHardExceeded
            } else if soft_warned {
                stripe.soft_warnings.fetch_add(1, Ordering::Relaxed);
                CostAttributionDecision::MeteredSoftWarning
            } else {
                CostAttributionDecision::MeteredWithinBudget
            };
        let tier: &str = inner.tier_label(rule_idx);
        let effective_soft_warned: bool = soft_warned || staged.monitored_hard_exceeded;
        let warning_opt: Option<&str> =
            if decision == CostAttributionDecision::MonitoredHardExceeded {
                Some(BUDGET_WARNING_HARD_MONITORED)
            } else if effective_soft_warned {
                Some(BUDGET_WARNING_SOFT)
            } else {
                None
            };
        inner.stamp_response_headers_fast(
            ctx.get_mut_response(),
            final_cost_units,
            new_total,
            tier,
            warning_opt,
            stripe,
        );
        write_summary_fields_in_place(
            ctx,
            tenant_slice,
            tier,
            decision,
            (
                final_cost_units,
                new_total,
                staged.ingress_bytes,
                egress_bytes,
                compute_ms,
                status_weight_bps,
            ),
            (
                effective_soft_warned,
                false,
                inner.monitor_only && (staged.monitored_hard_exceeded || hard_reached),
                false,
            ),
        );
    }

    /// Evaluates response egress with an explicit compute duration in milliseconds, charges the
    /// lock-free 64-shard ledger, stamps FinOps chargeback headers, and updates [`CostAttributionSummary`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<u64>` - Optional explicit wall-clock compute duration in milliseconds (`None` measures elapsed time from request hook).
    ///
    /// # Returns
    ///
    /// - `CostAttributionSummary` - Finalized per-request cost attribution summary.
    pub fn evaluate_response_with_compute_ms(
        &self,
        ctx: &mut Context,
        explicit_compute_ms: Option<u64>,
    ) -> CostAttributionSummary {
        self.evaluate_response_in_place(ctx, explicit_compute_ms);
        find_summary_ref(ctx).cloned().unwrap_or_default()
    }

    /// Evaluates response egress using wall-clock elapsed milliseconds since the request hook ran.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `CostAttributionSummary` - Finalized per-request cost attribution summary.
    #[inline]
    pub fn evaluate_response(&self, ctx: &mut Context) -> CostAttributionSummary {
        self.evaluate_response_with_compute_ms(ctx, None)
    }

    /// Exports a point-in-time FinOps ledger snapshot for one tenant.
    ///
    /// # Arguments
    ///
    /// - `&str` - Tenant identifier to inspect.
    ///
    /// # Returns
    ///
    /// - `Option<TenantCostSnapshot>` - Snapshot if the tenant has been recorded in the ledger.
    pub fn tenant_snapshot(&self, tenant: &str) -> Option<TenantCostSnapshot> {
        if !validate_tenant_id(tenant.as_bytes()) {
            return None;
        }
        let Self { inner } = self;
        let hash: u64 = fnv1a_hash(tenant.as_bytes());
        let slot: &TenantLedgerSlot = inner.find_ledger_slot(tenant, hash)?;
        Some(TenantCostSnapshot {
            tenant: read_slot_tenant_name(slot),
            total_units: slot.total_units.load(Ordering::Relaxed),
            request_count: slot.request_count.load(Ordering::Relaxed),
            ingress_bytes: slot.ingress_bytes.load(Ordering::Relaxed),
            egress_bytes: slot.egress_bytes.load(Ordering::Relaxed),
            compute_ms_total: slot.compute_ms_total.load(Ordering::Relaxed),
            rejected_count: slot.rejected_count.load(Ordering::Relaxed),
            warning_count: slot.warning_count.load(Ordering::Relaxed),
        })
    }

    /// Exports sorted point-in-time FinOps ledger snapshots for all recorded tenants.
    ///
    /// # Returns
    ///
    /// - `Vec<TenantCostSnapshot>` - Snapshots ordered deterministically by tenant identifier.
    pub fn all_snapshots(&self) -> Vec<TenantCostSnapshot> {
        let Self { inner } = self;
        let mut out: Vec<TenantCostSnapshot> = Vec::new();
        for shard in inner.ledger_shards.iter() {
            for slot in shard.slots.iter() {
                if slot.state.load(Ordering::Acquire) == SLOT_STATE_ACTIVE {
                    out.push(TenantCostSnapshot {
                        tenant: read_slot_tenant_name(slot),
                        total_units: slot.total_units.load(Ordering::Relaxed),
                        request_count: slot.request_count.load(Ordering::Relaxed),
                        ingress_bytes: slot.ingress_bytes.load(Ordering::Relaxed),
                        egress_bytes: slot.egress_bytes.load(Ordering::Relaxed),
                        compute_ms_total: slot.compute_ms_total.load(Ordering::Relaxed),
                        rejected_count: slot.rejected_count.load(Ordering::Relaxed),
                        warning_count: slot.warning_count.load(Ordering::Relaxed),
                    });
                }
            }
        }
        out.sort_by(|a: &TenantCostSnapshot, b: &TenantCostSnapshot| {
            a.get_tenant().cmp(b.get_tenant())
        });
        out
    }

    /// Atomically drains and returns all non-zero per-tenant ledger snapshots for periodic billing export.
    ///
    /// # Returns
    ///
    /// - `Vec<TenantCostSnapshot>` - Drained snapshots ordered deterministically by tenant identifier.
    pub fn drain_snapshots(&self) -> Vec<TenantCostSnapshot> {
        let Self { inner } = self;
        let mut out: Vec<TenantCostSnapshot> = Vec::new();
        for shard in inner.ledger_shards.iter() {
            for slot in shard.slots.iter() {
                if slot.state.load(Ordering::Acquire) == SLOT_STATE_ACTIVE {
                    let total_units: u64 = slot.total_units.swap(0, Ordering::Relaxed);
                    let request_count: u64 = slot.request_count.swap(0, Ordering::Relaxed);
                    let ingress_bytes: u64 = slot.ingress_bytes.swap(0, Ordering::Relaxed);
                    let egress_bytes: u64 = slot.egress_bytes.swap(0, Ordering::Relaxed);
                    let compute_ms_total: u64 = slot.compute_ms_total.swap(0, Ordering::Relaxed);
                    let rejected_count: u64 = slot.rejected_count.swap(0, Ordering::Relaxed);
                    let warning_count: u64 = slot.warning_count.swap(0, Ordering::Relaxed);
                    let has_activity: bool = total_units > 0 || request_count > 0;
                    if has_activity || rejected_count > 0 {
                        out.push(TenantCostSnapshot {
                            tenant: read_slot_tenant_name(slot),
                            total_units,
                            request_count,
                            ingress_bytes,
                            egress_bytes,
                            compute_ms_total,
                            rejected_count,
                            warning_count,
                        });
                    }
                }
            }
        }
        out.sort_by(|a: &TenantCostSnapshot, b: &TenantCostSnapshot| {
            a.get_tenant().cmp(b.get_tenant())
        });
        out
    }

    /// Resets all accumulated micro-credit and usage counters for one tenant back to zero.
    ///
    /// # Arguments
    ///
    /// - `&str` - Tenant identifier to reset.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the tenant existed in the ledger and was reset; `false` otherwise.
    pub fn reset_tenant(&self, tenant: &str) -> bool {
        if !validate_tenant_id(tenant.as_bytes()) {
            return false;
        }
        let Self { inner } = self;
        let hash: u64 = fnv1a_hash(tenant.as_bytes());
        let Some(slot) = inner.find_ledger_slot(tenant, hash) else {
            return false;
        };
        slot.total_units.store(0, Ordering::Relaxed);
        slot.request_count.store(0, Ordering::Relaxed);
        slot.ingress_bytes.store(0, Ordering::Relaxed);
        slot.egress_bytes.store(0, Ordering::Relaxed);
        slot.compute_ms_total.store(0, Ordering::Relaxed);
        slot.rejected_count.store(0, Ordering::Relaxed);
        slot.warning_count.store(0, Ordering::Relaxed);
        true
    }

    /// Aggregates point-in-time atomic telemetry across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `CostAttributionStats` - Aggregated telemetry counters.
    pub fn stats(&self) -> CostAttributionStats {
        let Self { inner } = self;
        let mut total_requests: u64 = 0;
        let mut total_responses: u64 = 0;
        let mut allowed_disabled: u64 = 0;
        let mut allowed_excluded: u64 = 0;
        let mut metered_requests: u64 = 0;
        let mut soft_warnings: u64 = 0;
        let mut rejected_hard_budget: u64 = 0;
        let mut monitor_only_violations: u64 = 0;
        let mut fallback_tenant_count: u64 = 0;
        let mut total_cost_units: u64 = 0;
        let mut total_ingress_bytes: u64 = 0;
        let mut total_egress_bytes: u64 = 0;
        let mut total_compute_ms: u64 = 0;
        let mut headers_written: u64 = 0;
        let mut ledger_overflow_events: u64 = 0;
        for stripe in &inner.telemetry {
            total_requests =
                total_requests.saturating_add(stripe.total_requests.load(Ordering::Relaxed));
            total_responses =
                total_responses.saturating_add(stripe.total_responses.load(Ordering::Relaxed));
            allowed_disabled =
                allowed_disabled.saturating_add(stripe.allowed_disabled.load(Ordering::Relaxed));
            allowed_excluded =
                allowed_excluded.saturating_add(stripe.allowed_excluded.load(Ordering::Relaxed));
            metered_requests =
                metered_requests.saturating_add(stripe.metered_requests.load(Ordering::Relaxed));
            soft_warnings =
                soft_warnings.saturating_add(stripe.soft_warnings.load(Ordering::Relaxed));
            rejected_hard_budget = rejected_hard_budget
                .saturating_add(stripe.rejected_hard_budget.load(Ordering::Relaxed));
            monitor_only_violations = monitor_only_violations
                .saturating_add(stripe.monitor_only_violations.load(Ordering::Relaxed));
            fallback_tenant_count = fallback_tenant_count
                .saturating_add(stripe.fallback_tenant_count.load(Ordering::Relaxed));
            total_cost_units =
                total_cost_units.saturating_add(stripe.total_cost_units.load(Ordering::Relaxed));
            total_ingress_bytes = total_ingress_bytes
                .saturating_add(stripe.total_ingress_bytes.load(Ordering::Relaxed));
            total_egress_bytes = total_egress_bytes
                .saturating_add(stripe.total_egress_bytes.load(Ordering::Relaxed));
            total_compute_ms =
                total_compute_ms.saturating_add(stripe.total_compute_ms.load(Ordering::Relaxed));
            headers_written =
                headers_written.saturating_add(stripe.headers_written.load(Ordering::Relaxed));
            ledger_overflow_events = ledger_overflow_events
                .saturating_add(stripe.ledger_overflow_events.load(Ordering::Relaxed));
        }
        CostAttributionStats {
            total_requests,
            total_responses,
            allowed_disabled,
            allowed_excluded,
            metered_requests,
            soft_warnings,
            rejected_hard_budget,
            monitor_only_violations,
            fallback_tenant_count,
            total_cost_units,
            total_ingress_bytes,
            total_egress_bytes,
            total_compute_ms,
            headers_written,
            ledger_overflow_events,
        }
    }

    /// Zero-future synchronous request fast path invoked by [`CostAttributionRequestHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to trigger async hard-budget rejection.
    #[inline]
    pub(crate) fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        if self.evaluate_request_in_place(ctx) {
            None
        } else {
            Some(Status::Continue)
        }
    }

    /// Executes asynchronous hard-budget wire rejection when [`Self::process_request_sync`] signaled rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending rejection, or [`Status::Continue`].
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let already_rejected: bool =
            find_summary_ref(ctx).is_some_and(CostAttributionSummary::get_blocked);
        if !already_rejected && !self.evaluate_request_in_place(ctx) {
            return Status::Continue;
        }
        self.send_reject(stream, ctx).await;
        Status::Reject
    }

    /// Sends a frozen HTTP/1.1 hard-budget rejection frame (full or `HEAD`) or HTTP/2 and HTTP/3 fallback response.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        if is_h11 {
            let is_head: bool = ctx.get_request().get_method().is_head();
            let wire: &[u8] = if is_head {
                &inner.frozen_reject_h1_head
            } else {
                &inner.frozen_reject_h1_full
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(inner.reject_status)
            .set_header(CONTENT_TYPE, &*inner.reject_content_type)
            .set_body(&*inner.reject_body);
        if inner.emit_headers {
            set_response_header_case_insensitive(
                response.get_mut_headers(),
                HEADER_COST_BUDGET_WARNING,
                BUDGET_WARNING_HARD_MONITORED,
            );
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Zero-future synchronous response fast path invoked by [`CostAttributionResponseHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    pub(crate) fn process_response_sync(&self, ctx: &mut Context) -> Option<Status> {
        self.evaluate_response_in_place(ctx, None);
        Some(Status::Continue)
    }
}

/// Inherent implementation of [`CostAttributionPlugin`].
impl CostAttributionPlugin {
    /// Compiles and installs the process-wide [`CostAttributionEngine`] singleton.
    ///
    /// # Arguments
    ///
    /// - `CostAttributionConfig` - Declarative FinOps cost attribution configuration.
    ///
    /// # Returns
    ///
    /// - `Result<CostAttributionEngine, CostAttributionError>` - Installed engine handle, or validation/duplicate-init error.
    pub fn init(
        config: CostAttributionConfig,
    ) -> Result<CostAttributionEngine, CostAttributionError> {
        let engine: CostAttributionEngine = CostAttributionEngine::new(config)?;
        match GLOBAL_ENGINE.set(engine.clone()) {
            Ok(()) => Ok(engine),
            Err(_) => Err(CostAttributionError::AlreadyInitialized),
        }
    }

    /// Returns a cloned handle to the globally installed [`CostAttributionEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<CostAttributionEngine>` - Installed global engine handle.
    #[inline]
    pub fn engine() -> Option<CostAttributionEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Retrieves the per-request [`CostAttributionSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<CostAttributionSummary>` - Recorded summary for the active request.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<CostAttributionSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Marks the active request to bypass cost metering and budget enforcement.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: CostAttributionSummary = CostAttributionSummary::default();
        let _: &mut CostAttributionSummary = summary
            .set_decision(CostAttributionDecision::AllowBypassed)
            .set_bypassed(true);
        set_summary_attr_reusing_slot(ctx, summary);
    }

    /// Returns aggregated telemetry counters from the globally installed engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `CostAttributionStats` - Aggregated global telemetry snapshot.
    #[inline]
    pub fn stats() -> CostAttributionStats {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.stats(),
            None => CostAttributionStats::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`CostAttributionRequestHook`] (`#[request_middleware(-163)]`).
impl ServerHook for CostAttributionRequestHook {
    /// Creates a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/uninitialized, or `None` to trigger async hard-budget rejection.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Executes the request hook asynchronously when hard-budget wire rejection is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] on enforced hard-budget exhaustion, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`CostAttributionResponseHook`] (`#[response_middleware(-3)]`).
impl ServerHook for CostAttributionResponseHook {
    /// Creates a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path metering cost and stamping chargeback headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_response_sync(ctx)
    }

    /// Executes the response hook asynchronously when invoked directly outside the inline sync fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        let _: CostAttributionSummary = engine.evaluate_response(ctx);
        Status::Continue
    }
}
