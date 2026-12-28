use super::*;

/// Constructors for [`TenantRecord`].
impl TenantRecord {
    /// Creates an active [`TenantRecord`] with `id` and `plan`.
    ///
    /// # Arguments
    ///
    /// - `I` - Tenant identifier.
    /// - `P` - Subscription plan or tier name.
    ///
    /// # Returns
    ///
    /// - `Self` - Active tenant record.
    pub fn active<I, P>(id: I, plan: P) -> Self
    where
        I: Into<String>,
        P: Into<String>,
    {
        Self {
            id: id.into(),
            status: TenantStatus::Active,
            plan: plan.into(),
        }
    }

    /// Creates a suspended [`TenantRecord`] that causes requests to receive `403 Forbidden`.
    ///
    /// # Arguments
    ///
    /// - `I` - Tenant identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Suspended tenant record.
    pub fn suspended<I>(id: I) -> Self
    where
        I: Into<String>,
    {
        Self {
            id: id.into(),
            status: TenantStatus::Suspended,
            plan: String::new(),
        }
    }
}

/// Context extraction helper for [`TenantContext`].
impl TenantContext {
    /// Retrieves the resolved [`TenantContext`] attached by [`TenantHook`] from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Resolved tenant context, if present.
    #[inline]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        find_tenant_context_ref(ctx).cloned()
    }
}

/// Default construction for [`TenantConfig`].
impl Default for TenantConfig {
    /// Constructs a [`TenantConfig`] inspecting `x-tenant-id` without requiring pre-registration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            header_name: DEFAULT_TENANT_HEADER.to_owned(),
            base_domain: None,
            path_prefix: None,
            default_tenant: None,
            require_known: false,
            tenants: Vec::new(),
            exempt_prefixes: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`TenantConfig`].
impl TenantConfig {
    /// Configures subdomain extraction under `base_domain` (for example `"app.example.com"`).
    ///
    /// # Arguments
    ///
    /// - `D` - Base domain without leading dot.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_base_domain<D>(mut self, base_domain: D) -> Self
    where
        D: Into<String>,
    {
        self.set_base_domain(Some(base_domain.into()));
        self
    }

    /// Configures path-prefix tenant extraction (for example `"/t"` matches `"/t/acme/..."`).
    ///
    /// # Arguments
    ///
    /// - `P` - Leading path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.set_path_prefix(Some(prefix.into()));
        self
    }

    /// Configures whether unknown tenant IDs are rejected with `404 Not Found`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Require tenant registration.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_require_known(mut self, require: bool) -> Self {
        self.set_require_known(require);
        self
    }

    /// Registers a static [`TenantRecord`] in the compiled directory.
    ///
    /// # Arguments
    ///
    /// - `TenantRecord` - Tenant metadata entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tenant(mut self, record: TenantRecord) -> Self {
        self.get_mut_tenants().push(record);
        self
    }

    /// Configures path prefixes exempt from tenant resolution.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exempt prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Resolution engine for [`TenantPlugin`].
impl TenantPlugin {
    /// Validates that a tenant identifier is non-empty, `<= MAX_TENANT_ID_LEN`, and `[a-zA-Z0-9_-]`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate tenant ID.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when syntactically valid.
    #[inline(always)]
    pub fn is_valid_tenant_id(id: &str) -> bool {
        let bytes: &[u8] = id.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_TENANT_ID_LEN {
            return false;
        }
        is_valid_tenant_id_simd(bytes)
    }

    /// Compiles a standalone [`TenantPlugin`] from `config` and an optional custom [`TenantResolver`].
    ///
    /// # Arguments
    ///
    /// - `TenantConfig` - Tenant configuration.
    /// - `Option<Arc<dyn TenantResolver>>` - Optional dynamic resolver.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: TenantConfig, resolver: Option<Arc<dyn TenantResolver>>) -> Self {
        let header_lower: String = config.get_header_name().trim().to_ascii_lowercase();
        let dot_base_domain: Option<String> =
            config
                .try_get_base_domain()
                .as_ref()
                .and_then(|d: &String| {
                    let clean: &str = d.trim().trim_start_matches('.');
                    if clean.is_empty() {
                        None
                    } else {
                        Some(format!(".{}", clean.to_ascii_lowercase()))
                    }
                });
        let normalized_path_prefix: Option<String> = config
            .try_get_path_prefix()
            .as_ref()
            .map(|p: &String| normalize_prefix(p));
        let exempt_prefixes: Box<[String]> = config
            .get_exempt_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let mut exempt_first_mask: u64 = 0;
        let mut has_root_exempt: bool = false;
        let mut min_exempt_prefix_len: usize = usize::MAX;
        for prefix in exempt_prefixes.iter() {
            let pb: &[u8] = prefix.as_bytes();
            min_exempt_prefix_len = min_exempt_prefix_len.min(pb.len());
            if pb.len() == 1 {
                has_root_exempt = true;
            } else {
                exempt_first_mask |= mask64_bit(pb[1]);
            }
        }
        let mut registry: HashMapXxHash3_64<String, TenantRecord> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prebuilt_contexts: HashMapXxHash3_64<String, [ArcAnySendSync; 4]> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for rec in config.get_tenants() {
            if rec.get_status() == TenantStatus::Active {
                let tenant_id: &String = rec.get_id();
                let plan: &String = rec.get_plan();
                prebuilt_contexts.insert(
                    tenant_id.clone(),
                    [
                        Arc::new(TenantContext {
                            tenant_id: tenant_id.clone(),
                            plan: plan.clone(),
                            source: TenantSource::Header,
                        }),
                        Arc::new(TenantContext {
                            tenant_id: tenant_id.clone(),
                            plan: plan.clone(),
                            source: TenantSource::Subdomain,
                        }),
                        Arc::new(TenantContext {
                            tenant_id: tenant_id.clone(),
                            plan: plan.clone(),
                            source: TenantSource::PathPrefix,
                        }),
                        Arc::new(TenantContext {
                            tenant_id: tenant_id.clone(),
                            plan: plan.clone(),
                            source: TenantSource::Default,
                        }),
                    ],
                );
            } else {
                let _: Option<[ArcAnySendSync; 4]> = prebuilt_contexts.remove(rec.get_id());
            }
            registry.insert(rec.get_id().clone(), rec.clone());
        }
        let (tenants_small_ids, tenants_small_vals): (Box<[Box<str>]>, Box<[SmallTenantVal]>) =
            if registry.len() <= TENANT_SMALL_MAX {
                let mut ids: Vec<Box<str>> = Vec::with_capacity(registry.len());
                let mut vals: Vec<SmallTenantVal> = Vec::with_capacity(registry.len());
                for rec in config.get_tenants() {
                    if let Some(latest) = registry.remove(rec.get_id()) {
                        let id: &String = latest.get_id();
                        let prebuilt: Option<[ArcAnySendSync; 4]> = prebuilt_contexts.remove(id);
                        ids.push(Box::from(id.as_str()));
                        vals.push(SmallTenantVal {
                            status: latest.get_status(),
                            plan: Box::from(latest.get_plan().as_str()),
                            prebuilt,
                        });
                    }
                }
                (ids.into_boxed_slice(), vals.into_boxed_slice())
            } else {
                (Box::new([]), Box::new([]))
            };
        let mut tenants_small_len_mask: u64 = 0;
        let mut tenants_small_first_mask: u64 = 0;
        for id in tenants_small_ids.iter() {
            let ib: &[u8] = id.as_bytes();
            tenants_small_len_mask |= 1u64 << (ib.len() - 1);
            tenants_small_first_mask |= mask64_bit(ib[0]);
        }
        let missing_wire: Vec<u8> =
            build_error_wire(HttpStatus::BadRequest, DEFAULT_MISSING_TENANT_BODY);
        let unknown_wire: Vec<u8> =
            build_error_wire(HttpStatus::NotFound, DEFAULT_UNKNOWN_TENANT_BODY);
        let suspended_wire: Vec<u8> =
            build_error_wire(HttpStatus::Forbidden, DEFAULT_SUSPENDED_TENANT_BODY);
        Self {
            config,
            header_lower,
            dot_base_domain,
            normalized_path_prefix,
            exempt_first_mask,
            has_root_exempt,
            min_exempt_prefix_len,
            exempt_prefixes,
            tenants_small_ids,
            tenants_small_len_mask,
            tenants_small_first_mask,
            tenants_small_vals,
            registry,
            prebuilt_contexts,
            resolver,
            missing_wire,
            unknown_wire,
            suspended_wire,
        }
    }

    /// Installs the global [`TenantPlugin`] with an optional dynamic resolver once.
    ///
    /// # Arguments
    ///
    /// - `TenantConfig` - Tenant configuration.
    /// - `Option<Arc<dyn TenantResolver>>` - Optional dynamic tenant resolver.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    fn init_inner(
        config: TenantConfig,
        resolver: Option<Arc<dyn TenantResolver>>,
    ) -> &'static Self {
        TENANT_PLUGIN.get_or_init(|| Self::new(config, resolver))
    }

    /// Initializes the global [`TenantPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `TenantConfig` - Tenant configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: TenantConfig) -> &'static Self {
        Self::init_inner(config, None)
    }

    /// Initializes the global [`TenantPlugin`] singleton with a custom [`TenantResolver`].
    ///
    /// # Arguments
    ///
    /// - `TenantConfig` - Tenant configuration.
    /// - `Arc<dyn TenantResolver>` - Dynamic tenant resolver.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init_with_resolver(
        config: TenantConfig,
        resolver: Arc<dyn TenantResolver>,
    ) -> &'static Self {
        Self::init_inner(config, Some(resolver))
    }

    /// Returns the initialized global [`TenantPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        TENANT_PLUGIN.get()
    }

    /// Reports whether `path` matches any configured exempt prefix using the prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempt.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_path_exempt(&self, path: &str) -> bool {
        let Self {
            exempt_first_mask,
            has_root_exempt,
            min_exempt_prefix_len,
            exempt_prefixes,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        if pb.len() < *min_exempt_prefix_len {
            return false;
        }
        if !*has_root_exempt && (*exempt_first_mask & mask64_bit(pb[1])) == 0 {
            return false;
        }
        exempt_prefixes
            .iter()
            .any(|p: &String| path_matches_prefix(path, p))
    }

    /// Looks up a mutable attribute slot for [`ATTR_TENANT_CONTEXT_MAP_KEY`], avoiding SipHash on small maps.
    ///
    /// # Arguments
    ///
    /// - `&mut HashMap<String, ArcAnySendSync>` - Context attribute map.
    ///
    /// # Returns
    ///
    /// - `Option<&mut ArcAnySendSync>` - Existing attribute slot, if present.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn find_tenant_slot_mut(
        attrs: &mut HashMap<String, ArcAnySendSync>,
    ) -> Option<&mut ArcAnySendSync> {
        if attrs.is_empty() {
            return None;
        }
        if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, slot) in attrs.iter_mut() {
                if k.as_str() == ATTR_TENANT_CONTEXT_MAP_KEY {
                    return Some(slot);
                }
            }
            return None;
        }
        attrs.get_mut(ATTR_TENANT_CONTEXT_MAP_KEY)
    }

    /// Stores a prebuilt `ArcAnySendSync` [`TenantContext`] in `ctx`, skipping atomic refcount ops when identical.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `&ArcAnySendSync` - Borrowed prebuilt [`TenantContext`] attribute value.
    #[inline(always)]
    fn put_tenant_arc_ref(ctx: &mut Context, arc_ref: &ArcAnySendSync) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = Self::find_tenant_slot_mut(attrs) {
            if Arc::ptr_eq(slot, arc_ref) {
                return;
            }
            *slot = Arc::clone(arc_ref);
            return;
        }
        attrs.insert(ATTR_TENANT_CONTEXT_MAP_KEY.to_owned(), Arc::clone(arc_ref));
    }

    /// Stores a dynamic unregistered [`TenantContext`] in `ctx`, reusing existing `String` capacity in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `&str` - Verified tenant identifier slice.
    /// - `TenantSource` - Extraction source.
    #[inline(always)]
    fn put_tenant_unregistered_in_place(ctx: &mut Context, tenant_id: &str, source: TenantSource) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = Self::find_tenant_slot_mut(attrs) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<TenantContext>()
            {
                if existing.tenant_id.as_str() != tenant_id {
                    existing.tenant_id.clear();
                    existing.tenant_id.push_str(tenant_id);
                }
                existing.plan.clear();
                existing.source = source;
                return;
            }
            *slot = Arc::new(TenantContext {
                tenant_id: tenant_id.to_owned(),
                plan: String::new(),
                source,
            });
            return;
        }
        ctx.set_attribute(
            ATTR_TENANT_CONTEXT,
            TenantContext {
                tenant_id: tenant_id.to_owned(),
                plan: String::new(),
                source,
            },
        );
    }

    /// Stores a dynamic [`TenantContext`] in `ctx`, reusing any unique existing `Arc` slot in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `TenantContext` - Resolved tenant context.
    #[inline(always)]
    fn put_tenant_dynamic(ctx: &mut Context, dynamic_ctx: TenantContext) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = Self::find_tenant_slot_mut(attrs) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<TenantContext>()
            {
                *existing = dynamic_ctx;
                return;
            }
            *slot = Arc::new(dynamic_ctx);
            return;
        }
        ctx.set_attribute(ATTR_TENANT_CONTEXT, dynamic_ctx);
    }

    /// Extracts the raw tenant identifier and matching [`TenantSource`] from `request`.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Compiled tenant plugin instance.
    /// - `&'a Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<(&'a str, TenantSource)>` - Validated tenant slice and extraction source.
    #[inline(always)]
    fn extract_tenant<'a>(&'a self, request: &'a Request) -> Option<(&'a str, TenantSource)> {
        let Self {
            config,
            header_lower,
            dot_base_domain,
            normalized_path_prefix,
            ..
        } = self;
        let headers: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_headers();
        if !headers.is_empty() {
            if !header_lower.is_empty()
                && let Some(val) = find_request_header_back(headers, header_lower.as_str())
            {
                let vb: &[u8] = val.as_bytes();
                let trimmed: &'a str = if !vb.is_empty() && vb[0] > b' ' && vb[vb.len() - 1] > b' '
                {
                    val
                } else {
                    val.trim()
                };
                if TenantPlugin::is_valid_tenant_id(trimmed) {
                    return Some((trimmed, TenantSource::Header));
                }
            }
            if let Some(dot_base) = dot_base_domain
                && let Some(host_val) = find_request_header_back(headers, HOST)
                && let Some(sub) = extract_subdomain(host_val, dot_base)
            {
                return Some((sub, TenantSource::Subdomain));
            }
        }
        if let Some(prefix) = normalized_path_prefix
            && let Some(seg) = extract_path_tenant(request.get_path(), prefix)
        {
            return Some((seg, TenantSource::PathPrefix));
        }
        if let Some(default_id) = config.try_get_default_tenant() {
            return Some((default_id.as_str(), TenantSource::Default));
        }
        None
    }

    /// Looks up a tenant slot in `tenants_small_ids` using length and first-byte prefilter bitmasks.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate tenant identifier.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matching index in `tenants_small_ids`, if registered.
    #[inline(always)]
    fn find_small_tenant(&self, tenant_id: &str) -> Option<usize> {
        let Self {
            tenants_small_ids,
            tenants_small_len_mask,
            tenants_small_first_mask,
            ..
        } = self;
        let tb: &[u8] = tenant_id.as_bytes();
        let tlen: usize = tb.len();
        if (*tenants_small_len_mask & (1u64 << (tlen - 1))) == 0
            || (*tenants_small_first_mask & mask64_bit(tb[0])) == 0
        {
            return None;
        }
        for (idx, id) in tenants_small_ids.iter().enumerate() {
            let eb: &[u8] = id.as_bytes();
            if eb.len() == tlen && eb == tb {
                return Some(idx);
            }
        }
        None
    }

    /// Attempts to resolve and attach [`TenantContext`] synchronously including custom [`TenantResolver`] lookups.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when exempt or resolved synchronously; `None` after stashing rejection kind.
    #[inline]
    pub(crate) fn try_resolve_into_context_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            config,
            tenants_small_ids,
            tenants_small_vals,
            registry,
            prebuilt_contexts,
            resolver,
            ..
        } = self;
        let mut stack_tid: [MaybeUninit<u8>; MAX_TENANT_ID_LEN] =
            [const { MaybeUninit::uninit() }; MAX_TENANT_ID_LEN];
        let mut stack_tid_len: usize = 0;
        let mut stack_tid_source: TenantSource = TenantSource::Header;
        let mut prebuilt_ref: Option<&ArcAnySendSync> = None;
        let mut outcome: SyncTenantOutcome = SyncTenantOutcome::Exempt;
        {
            let request: &Request = ctx.get_request();
            let path: &str = request.get_path();
            if !self.is_path_exempt(path) {
                if let Some((tenant_id, source)) = self.extract_tenant(request) {
                    let source_idx: usize = match source {
                        TenantSource::Header => 0,
                        TenantSource::Subdomain => 1,
                        TenantSource::PathPrefix => 2,
                        TenantSource::Default => 3,
                    };
                    if !tenants_small_ids.is_empty() {
                        if let Some(idx) = self.find_small_tenant(tenant_id) {
                            if let Some(ref arcs) = tenants_small_vals[idx].prebuilt {
                                prebuilt_ref = Some(&arcs[source_idx]);
                            } else {
                                outcome = SyncTenantOutcome::Reject(TenantRejectKind::Suspended);
                            }
                        } else if let Some(custom) = resolver
                            && let Some(rec) = custom.resolve(tenant_id)
                        {
                            let TenantRecord { id, status, plan }: TenantRecord = rec;
                            outcome = match status {
                                TenantStatus::Active => SyncTenantOutcome::Dynamic(TenantContext {
                                    tenant_id: id,
                                    plan,
                                    source,
                                }),
                                TenantStatus::Suspended => {
                                    SyncTenantOutcome::Reject(TenantRejectKind::Suspended)
                                }
                            };
                        } else if config.get_require_known() {
                            outcome = SyncTenantOutcome::Reject(TenantRejectKind::Unknown);
                        } else {
                            let tb: &[u8] = tenant_id.as_bytes();
                            unsafe {
                                copy_nonoverlapping(
                                    tb.as_ptr(),
                                    stack_tid.as_mut_ptr().cast::<u8>(),
                                    tb.len(),
                                );
                            }
                            stack_tid_len = tb.len();
                            stack_tid_source = source;
                        }
                    } else if !prebuilt_contexts.is_empty()
                        && let Some(arcs) = prebuilt_contexts.get(tenant_id)
                    {
                        prebuilt_ref = Some(&arcs[source_idx]);
                    } else if !registry.is_empty() && registry.contains_key(tenant_id) {
                        outcome = SyncTenantOutcome::Reject(TenantRejectKind::Suspended);
                    } else if let Some(custom) = resolver
                        && let Some(rec) = custom.resolve(tenant_id)
                    {
                        let TenantRecord { id, status, plan }: TenantRecord = rec;
                        outcome = match status {
                            TenantStatus::Active => SyncTenantOutcome::Dynamic(TenantContext {
                                tenant_id: id,
                                plan,
                                source,
                            }),
                            TenantStatus::Suspended => {
                                SyncTenantOutcome::Reject(TenantRejectKind::Suspended)
                            }
                        };
                    } else if config.get_require_known() {
                        outcome = SyncTenantOutcome::Reject(TenantRejectKind::Unknown);
                    } else {
                        let tb: &[u8] = tenant_id.as_bytes();
                        unsafe {
                            copy_nonoverlapping(
                                tb.as_ptr(),
                                stack_tid.as_mut_ptr().cast::<u8>(),
                                tb.len(),
                            );
                        }
                        stack_tid_len = tb.len();
                        stack_tid_source = source;
                    }
                } else {
                    outcome = SyncTenantOutcome::Reject(TenantRejectKind::Missing);
                }
            }
        }
        if let Some(arc_ref) = prebuilt_ref {
            Self::put_tenant_arc_ref(ctx, arc_ref);
            return Some(Status::Continue);
        }
        if stack_tid_len > 0 {
            let tid_ref: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(
                    stack_tid.as_ptr().cast::<u8>(),
                    stack_tid_len,
                ))
            };
            Self::put_tenant_unregistered_in_place(ctx, tid_ref, stack_tid_source);
            return Some(Status::Continue);
        }
        match outcome {
            SyncTenantOutcome::Exempt => Some(Status::Continue),
            SyncTenantOutcome::Dynamic(dynamic_ctx) => {
                Self::put_tenant_dynamic(ctx, dynamic_ctx);
                Some(Status::Continue)
            }
            SyncTenantOutcome::Reject(kind) => {
                store_tenant_reject(ctx, kind);
                None
            }
        }
    }

    /// Resolves tenant identity and status for `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `TenantResolution` - Exempt, Resolved, Missing, Unknown, or Suspended outcome.
    #[inline]
    pub fn resolve(&self, request: &Request) -> TenantResolution {
        let Self {
            config,
            tenants_small_ids,
            tenants_small_vals,
            registry,
            resolver,
            ..
        } = self;
        let path: &str = request.get_path();
        if self.is_path_exempt(path) {
            return TenantResolution::Exempt;
        }
        let Some((tenant_id, source)) = self.extract_tenant(request) else {
            return TenantResolution::Missing;
        };
        if !tenants_small_ids.is_empty() {
            if let Some(idx) = self.find_small_tenant(tenant_id) {
                let val: &SmallTenantVal = &tenants_small_vals[idx];
                return match val.status {
                    TenantStatus::Active => TenantResolution::Resolved(TenantContext {
                        tenant_id: tenants_small_ids[idx].to_string(),
                        plan: val.plan.to_string(),
                        source,
                    }),
                    TenantStatus::Suspended => TenantResolution::Suspended,
                };
            }
        } else if !registry.is_empty()
            && let Some(rec) = registry.get(tenant_id)
        {
            return match rec.get_status() {
                TenantStatus::Active => TenantResolution::Resolved(TenantContext {
                    tenant_id: rec.get_id().clone(),
                    plan: rec.get_plan().clone(),
                    source,
                }),
                TenantStatus::Suspended => TenantResolution::Suspended,
            };
        }
        if let Some(custom) = resolver
            && let Some(rec) = custom.resolve(tenant_id)
        {
            let TenantRecord { id, status, plan }: TenantRecord = rec;
            return match status {
                TenantStatus::Active => TenantResolution::Resolved(TenantContext {
                    tenant_id: id,
                    plan,
                    source,
                }),
                TenantStatus::Suspended => TenantResolution::Suspended,
            };
        }
        if config.get_require_known() {
            TenantResolution::Unknown
        } else {
            TenantResolution::Resolved(TenantContext {
                tenant_id: tenant_id.to_owned(),
                plan: String::new(),
                source,
            })
        }
    }
}

/// Implements [`ServerHook`] for [`TenantHook`].
impl ServerHook for TenantHook {
    /// Constructs a per-request [`TenantHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously resolves static/unregistered active tenants and exempt paths without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, exempt, or admitted; `None` on rejection or custom resolver.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = TenantPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.try_resolve_into_context_sync(ctx)
    }

    /// Resolves tenant identity, rejects invalid/unknown/suspended tenants, and attaches [`TenantContext`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted; `Status::Reject` on `400`/`403`/`404`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = TenantPlugin::get() else {
            return Status::Continue;
        };
        if let Some(reject_kind) = take_tenant_reject(ctx) {
            let TenantPlugin {
                missing_wire,
                unknown_wire,
                suspended_wire,
                ..
            } = plugin;
            let wire: &Vec<u8> = match reject_kind {
                TenantRejectKind::Missing => missing_wire,
                TenantRejectKind::Unknown => unknown_wire,
                TenantRejectKind::Suspended => suspended_wire,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return Status::Reject;
        }
        match plugin.resolve(ctx.get_request()) {
            TenantResolution::Exempt => Status::Continue,
            TenantResolution::Resolved(tenant_ctx) => {
                TenantPlugin::put_tenant_dynamic(ctx, tenant_ctx);
                Status::Continue
            }
            TenantResolution::Missing => {
                let TenantPlugin { missing_wire, .. } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(missing_wire).await;
                Status::Reject
            }
            TenantResolution::Unknown => {
                let TenantPlugin { unknown_wire, .. } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(unknown_wire).await;
                Status::Reject
            }
            TenantResolution::Suspended => {
                let TenantPlugin { suspended_wire, .. } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(suspended_wire).await;
                Status::Reject
            }
        }
    }
}
