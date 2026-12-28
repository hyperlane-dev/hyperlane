use super::*;

/// Formats [`RbacError`] for diagnostics.
impl Display for RbacError {
    /// Renders a human-readable RBAC compilation error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyPermissions => f.write_str(ERR_TOO_MANY_PERMISSIONS),
            Self::EmptyRoleName => f.write_str(ERR_EMPTY_ROLE_NAME),
            Self::EmptyPermission => f.write_str(ERR_EMPTY_PERMISSION),
            Self::EmptyRoutePath => f.write_str(ERR_EMPTY_ROUTE_PATH),
        }
    }
}

/// Marks [`RbacError`] as a standard error type.
impl Error for RbacError {}

/// Inherent 256-bit bitset operations for [`PermissionSet`].
impl PermissionSet {
    /// Creates an empty [`PermissionSet`] with all 256 bits cleared.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty permission bitset.
    #[inline(always)]
    pub const fn empty() -> Self {
        Self { words: [0; 4] }
    }

    /// Sets permission bit `bit` (`0..256`) in place; out-of-range indices are ignored.
    ///
    /// # Arguments
    ///
    /// - `usize` - Zero-based permission bit index.
    #[inline(always)]
    pub fn insert(&mut self, bit: usize) {
        if bit >= MAX_RBAC_PERMISSIONS {
            return;
        }
        let Self { words } = self;
        words[bit >> 6] |= 1u64 << (bit & 63);
    }

    /// Reports whether permission bit `bit` is set.
    ///
    /// # Arguments
    ///
    /// - `usize` - Zero-based permission bit index.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when set.
    #[inline(always)]
    pub fn contains(&self, bit: usize) -> bool {
        if bit >= MAX_RBAC_PERMISSIONS {
            return false;
        }
        let Self { words } = self;
        (words[bit >> 6] & (1u64 << (bit & 63))) != 0
    }

    /// Reports whether all 256 bits are zero.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        let Self { words } = self;
        let lo: u64 = words[0] | words[1];
        let hi: u64 = words[2] | words[3];
        (lo | hi) == 0
    }

    /// Computes bitwise union into `self`, returning `true` when any new bit was set.
    ///
    /// # Arguments
    ///
    /// - `Self` - Bitset to merge into `self`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `self` changed.
    #[inline(always)]
    pub fn union_in_place(&mut self, other: Self) -> bool {
        let Self { words } = self;
        let w0: u64 = words[0] | other.words[0];
        let w1: u64 = words[1] | other.words[1];
        let w2: u64 = words[2] | other.words[2];
        let w3: u64 = words[3] | other.words[3];
        let changed: bool =
            (w0 != words[0]) | (w1 != words[1]) | (w2 != words[2]) | (w3 != words[3]);
        words[0] = w0;
        words[1] = w1;
        words[2] = w2;
        words[3] = w3;
        changed
    }

    /// Computes `self & !deny` without modifying `self`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Explicit deny bitset to subtract.
    ///
    /// # Returns
    ///
    /// - `Self` - Effective allow bitset after subtracting denies.
    #[inline(always)]
    pub fn difference(&self, deny: Self) -> Self {
        let Self { words } = self;
        Self {
            words: [
                words[0] & !deny.words[0],
                words[1] & !deny.words[1],
                words[2] & !deny.words[2],
                words[3] & !deny.words[3],
            ],
        }
    }

    /// Reports whether `self` contains every bit set in `required` in 4 bitwise instructions.
    ///
    /// # Arguments
    ///
    /// - `Self` - Required permission bitset.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `(self & required) == required`.
    #[inline(always)]
    pub fn contains_all(&self, required: Self) -> bool {
        let Self { words } = self;
        ((words[0] & required.words[0]) == required.words[0])
            & ((words[1] & required.words[1]) == required.words[1])
            & ((words[2] & required.words[2]) == required.words[2])
            & ((words[3] & required.words[3]) == required.words[3])
    }

    /// Reports whether `self` shares at least one bit with `other`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Candidate permission bitset.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `(self & other) != 0`.
    #[inline(always)]
    pub fn intersects(&self, other: Self) -> bool {
        let Self { words } = self;
        ((words[0] & other.words[0])
            | (words[1] & other.words[1])
            | (words[2] & other.words[2])
            | (words[3] & other.words[3]))
            != 0
    }
}

/// Inherent builders for [`RbacSubject`].
impl RbacSubject {
    /// Creates an [`RbacSubject`] from an iterator of role names.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of role names.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed subject.
    pub fn new<I, S>(roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            roles: roles.into_iter().map(Into::into).collect(),
        }
    }
}

/// Inherent builders for [`RoleDefinition`].
impl RoleDefinition {
    /// Creates a new role definition named `name`.
    ///
    /// # Arguments
    ///
    /// - `S` - Role name.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty role definition ready for fluent configuration.
    pub fn new<S>(name: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            inherits: Vec::new(),
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }

    /// Adds a parent role whose allow and deny bitsets are inherited transitively.
    ///
    /// # Arguments
    ///
    /// - `S` - Parent role name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated role definition.
    pub fn inherits<S>(mut self, parent: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_inherits().push(parent.into());
        self
    }

    /// Grants a permission directly on this role.
    ///
    /// # Arguments
    ///
    /// - `S` - Permission identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated role definition.
    pub fn allow<S>(mut self, permission: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allow().push(permission.into());
        self
    }

    /// Explicitly denies a permission on this role (overrides allow transitively).
    ///
    /// # Arguments
    ///
    /// - `S` - Permission identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated role definition.
    pub fn deny<S>(mut self, permission: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_deny().push(permission.into());
        self
    }
}

/// Inherent builders for [`RoutePolicy`].
impl RoutePolicy {
    /// Creates an exact-path [`RoutePolicy`] guarded across all HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact request path.
    ///
    /// # Returns
    ///
    /// - `Self` - Route policy ready for fluent configuration.
    pub fn exact<S>(path: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: false,
            method_mask: METHOD_ANY,
            required_permissions: Vec::new(),
            any_permissions: Vec::new(),
            require_authenticated: false,
            abac_conditions: Vec::new(),
        }
    }

    /// Creates a segment-bounded prefix [`RoutePolicy`] guarded across all HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Route policy ready for fluent configuration.
    pub fn prefix<S>(path: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: true,
            method_mask: METHOD_ANY,
            required_permissions: Vec::new(),
            any_permissions: Vec::new(),
            require_authenticated: false,
            abac_conditions: Vec::new(),
        }
    }

    /// Restricts this policy to the specified HTTP method bitmask.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `METHOD_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route policy.
    pub fn with_methods(mut self, method_mask: u16) -> Self {
        self.set_method_mask(method_mask);
        self
    }

    /// Adds a permission that the caller MUST hold.
    ///
    /// # Arguments
    ///
    /// - `S` - Required permission identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route policy.
    pub fn require_permission<S>(mut self, permission: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_required_permissions().push(permission.into());
        self
    }

    /// Adds a permission to the OR-set (at least one must be held when non-empty).
    ///
    /// # Arguments
    ///
    /// - `S` - Candidate permission identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route policy.
    pub fn require_any_permission<S>(mut self, permission: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_any_permissions().push(permission.into());
        self
    }

    /// Marks this policy as requiring at least one authenticated role.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether authentication is required.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route policy.
    pub fn with_require_authenticated(mut self, required: bool) -> Self {
        self.set_require_authenticated(required);
        self
    }

    /// Appends an ABAC context predicate to this policy.
    ///
    /// # Arguments
    ///
    /// - `AbacCondition` - ABAC guard condition.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route policy.
    pub fn with_abac(mut self, condition: AbacCondition) -> Self {
        self.get_mut_abac_conditions().push(condition);
        self
    }
}

/// Default construction for [`RbacConfig`].
impl Default for RbacConfig {
    /// Builds an empty [`RbacConfig`] in `Block` mode with default `Allow` fallback.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            roles: Vec::new(),
            routes: Vec::new(),
            exempt_prefixes: Vec::new(),
            mode: RbacMode::Block,
            default_policy: DefaultPolicy::Allow,
            roles_header: DEFAULT_RBAC_ROLES_HEADER.to_owned(),
            tenant_header: DEFAULT_RBAC_TENANT_HEADER.to_owned(),
        }
    }
}

/// Inherent builders for [`RbacConfig`].
impl RbacConfig {
    /// Registers a role definition.
    ///
    /// # Arguments
    ///
    /// - `RoleDefinition` - Role hierarchy definition.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_role(mut self, role: RoleDefinition) -> Self {
        self.get_mut_roles().push(role);
        self
    }

    /// Registers a route authorization policy.
    ///
    /// # Arguments
    ///
    /// - `RoutePolicy` - Route policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route(mut self, route: RoutePolicy) -> Self {
        self.get_mut_routes().push(route);
        self
    }

    /// Registers a segment-bounded path prefix exempt from authorization.
    ///
    /// # Arguments
    ///
    /// - `S` - Exempt path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Sets the enforcement mode (`Block` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `RbacMode` - Enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: RbacMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the fallback policy for requests matching no route rule.
    ///
    /// # Arguments
    ///
    /// - `DefaultPolicy` - Fallback policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: DefaultPolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Sets the request header carrying comma-separated caller roles.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_roles_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_roles_header(header.into());
        self
    }

    /// Sets the request header carrying the tenant identifier for ABAC checks.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tenant_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_tenant_header(header.into());
        self
    }
}

/// Inherent telemetry helpers for [`RbacMetrics`].
impl RbacMetrics {
    /// Creates a zero-initialized 32-stripe cache-line-isolated telemetry table.
    ///
    /// # Returns
    ///
    /// - `Self` - New telemetry store.
    pub(crate) fn new() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| RbacMetricStripe::default())),
        }
    }

    /// Records a single [`RbacDecision`] into the calling thread's isolated telemetry stripe.
    ///
    /// # Arguments
    ///
    /// - `RbacDecision` - Evaluated authorization decision.
    #[inline(always)]
    pub(crate) fn record(&self, decision: RbacDecision) {
        let Self { stripes } = self;
        let stripe: &RbacMetricStripe = &stripes[current_rbac_stripe()];
        match decision {
            RbacDecision::Allowed => {
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
            }
            RbacDecision::DeniedUnauthenticated => {
                stripe
                    .denied_unauthenticated
                    .fetch_add(1, Ordering::Relaxed);
            }
            RbacDecision::DeniedForbidden => {
                stripe.denied_forbidden.fetch_add(1, Ordering::Relaxed);
            }
            RbacDecision::DeniedExplicit => {
                stripe.denied_explicit.fetch_add(1, Ordering::Relaxed);
            }
            RbacDecision::Bypassed => {
                stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Sums all 32 stripes into a point-in-time [`RbacMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `RbacMetricsSnapshot` - Aggregated counts across all stripes.
    pub(crate) fn snapshot(&self) -> RbacMetricsSnapshot {
        let Self { stripes } = self;
        let mut snap: RbacMetricsSnapshot = RbacMetricsSnapshot::default();
        for s in stripes.iter() {
            snap.allowed += s.allowed.load(Ordering::Relaxed);
            snap.denied_unauthenticated += s.denied_unauthenticated.load(Ordering::Relaxed);
            snap.denied_forbidden += s.denied_forbidden.load(Ordering::Relaxed);
            snap.denied_explicit += s.denied_explicit.load(Ordering::Relaxed);
            snap.bypassed += s.bypassed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Inherent compilation and evaluation helpers for [`CompiledRbac`].
impl CompiledRbac {
    /// Compiles an [`RbacConfig`] using cycle-safe iterative bitset transitive closure.
    ///
    /// # Arguments
    ///
    /// - `RbacConfig` - Source configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RbacError>` - Compiled RBAC/ABAC engine or validation error.
    pub(crate) fn compile(config: RbacConfig) -> Result<Self, RbacError> {
        let mut perm_ids: HashMapXxHash3_64<String, u16> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let role_count: usize = config.get_roles().len();
        let mut role_names: Vec<String> = Vec::with_capacity(role_count);
        let mut name_to_idx: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut role_bits: Vec<CompiledRoleBits> = Vec::with_capacity(role_count);
        for def in config.get_roles() {
            let trimmed_name: &str = def.get_name().trim();
            if trimmed_name.is_empty() {
                return Err(RbacError::EmptyRoleName);
            }
            let mut allow_bits: PermissionSet = PermissionSet::empty();
            for perm in def.get_allow() {
                let bit: usize = intern_permission(&mut perm_ids, perm)?;
                allow_bits.insert(bit);
            }
            let mut deny_bits: PermissionSet = PermissionSet::empty();
            for perm in def.get_deny() {
                let bit: usize = intern_permission(&mut perm_ids, perm)?;
                deny_bits.insert(bit);
            }
            let idx: usize = role_names.len();
            let owned_name: String = trimmed_name.to_owned();
            name_to_idx.insert(owned_name.clone(), idx);
            role_names.push(owned_name);
            role_bits.push(CompiledRoleBits {
                allow: allow_bits,
                deny: deny_bits,
            });
        }
        let mut parent_edges: Vec<Vec<usize>> = Vec::with_capacity(role_count);
        for def in config.get_roles() {
            let mut parents: Vec<usize> = Vec::with_capacity(def.get_inherits().len());
            for parent_name in def.get_inherits() {
                if let Some(&p_idx) = name_to_idx.get(parent_name.trim()) {
                    parents.push(p_idx);
                }
            }
            parent_edges.push(parents);
        }
        let mut changed: bool = true;
        while changed {
            changed = false;
            for idx in 0..role_count {
                for &p_idx in &parent_edges[idx] {
                    let parent_bits: CompiledRoleBits = role_bits[p_idx];
                    let allow_changed: bool =
                        role_bits[idx].allow.union_in_place(parent_bits.allow);
                    let deny_changed: bool = role_bits[idx].deny.union_in_place(parent_bits.deny);
                    if allow_changed || deny_changed {
                        changed = true;
                    }
                }
            }
        }
        let mut role_map: HashMapXxHash3_64<String, CompiledRoleBits> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for (name, bits) in role_names.into_iter().zip(role_bits) {
            role_map.insert(name, bits);
        }
        let mut exact_buckets: HashMapXxHash3_64<String, Vec<CompiledRoutePolicy>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_list: Vec<CompiledRoutePolicy> = Vec::new();
        for route in config.get_routes() {
            let raw_path: &str = route.get_path().trim();
            if raw_path.is_empty() {
                return Err(RbacError::EmptyRoutePath);
            }
            let mut required_all: PermissionSet = PermissionSet::empty();
            for perm in route.get_required_permissions() {
                let bit: usize = intern_permission(&mut perm_ids, perm)?;
                required_all.insert(bit);
            }
            let mut required_any: PermissionSet = PermissionSet::empty();
            for perm in route.get_any_permissions() {
                let bit: usize = intern_permission(&mut perm_ids, perm)?;
                required_any.insert(bit);
            }
            let abac: Box<[CompiledAbacCondition]> = route
                .get_abac_conditions()
                .iter()
                .map(|cond: &AbacCondition| match cond {
                    AbacCondition::HeaderEquals { header, expected } => {
                        CompiledAbacCondition::HeaderEquals {
                            header_lower: header.trim().to_ascii_lowercase(),
                            expected: expected.clone(),
                        }
                    }
                    AbacCondition::QueryEquals { key, expected } => {
                        CompiledAbacCondition::QueryEquals {
                            key: key.clone(),
                            expected: expected.clone(),
                        }
                    }
                    AbacCondition::TenantMatches { expected } => {
                        CompiledAbacCondition::TenantMatches {
                            expected: expected.clone(),
                        }
                    }
                    AbacCondition::PathParamMatchesHeader {
                        param_index,
                        header,
                    } => CompiledAbacCondition::PathParamMatchesHeader {
                        param_index: *param_index,
                        header_lower: header.trim().to_ascii_lowercase(),
                    },
                })
                .collect::<Vec<CompiledAbacCondition>>()
                .into_boxed_slice();
            if route.get_is_prefix() {
                let prefix: String = normalize_prefix(raw_path);
                prefix_list.push(CompiledRoutePolicy {
                    prefix,
                    method_mask: route.get_method_mask(),
                    required_all,
                    required_any,
                    require_authenticated: route.get_require_authenticated(),
                    abac,
                });
            } else {
                let compiled_policy: CompiledRoutePolicy = CompiledRoutePolicy {
                    prefix: String::new(),
                    method_mask: route.get_method_mask(),
                    required_all,
                    required_any,
                    require_authenticated: route.get_require_authenticated(),
                    abac,
                };
                exact_buckets
                    .entry(raw_path.to_owned())
                    .or_default()
                    .push(compiled_policy);
            }
        }
        prefix_list.sort_by_key(|policy: &CompiledRoutePolicy| Reverse(policy.prefix.len()));
        let mut exact_routes: HashMapXxHash3_64<String, Box<[CompiledRoutePolicy]>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for (path, policies) in exact_buckets {
            exact_routes.insert(path, policies.into_boxed_slice());
        }
        let exempt_prefixes: Box<[String]> = config
            .get_exempt_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let role_small: Box<[(Box<str>, CompiledRoleBits)]> =
            if role_map.len() <= SMALL_ROLE_LINEAR_LIMIT {
                role_map
                    .iter()
                    .map(|(name, bits): (&String, &CompiledRoleBits)| (name.as_str().into(), *bits))
                    .collect::<Vec<(Box<str>, CompiledRoleBits)>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let mut role_first_mask: [u64; 4] = [0u64; 4];
        let mut role_len_mask: u64 = 0;
        let mut role_min_len: usize = usize::MAX;
        let mut role_max_len: usize = 0;
        for name in role_map.keys() {
            let nb: &[u8] = name.as_bytes();
            let nlen: usize = nb.len();
            role_len_mask |= rbac_len_bit(nlen);
            if nlen < role_min_len {
                role_min_len = nlen;
            }
            if nlen > role_max_len {
                role_max_len = nlen;
            }
            let b0: u8 = nb[0];
            role_first_mask[(b0 >> 6) as usize] |= 1u64 << (b0 & 63);
        }
        let has_exact_routes: bool = !exact_routes.is_empty();
        let exact_strs: Vec<&str> = exact_routes.keys().map(String::as_str).collect();
        let (exact_first_mask, exact_non_root_min_len, has_root_exact_route): (
            [u64; 4],
            usize,
            bool,
        ) = build_path_mix_mask(&exact_strs);
        let mut exact_len_mask: u64 = 0;
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_max_len: usize = 0;
        let mut exact_method_union: u16 = 0;
        for (path, policies) in exact_routes.iter() {
            let plen: usize = path.len();
            exact_len_mask |= rbac_len_bit(plen);
            if plen < exact_min_len {
                exact_min_len = plen;
            }
            if plen > exact_max_len {
                exact_max_len = plen;
            }
            for policy in policies.iter() {
                exact_method_union |= policy.method_mask;
            }
        }
        let exact_small: Box<[ExactRouteEntry]> =
            if exact_routes.len() <= SMALL_EXACT_ROUTE_LINEAR_LIMIT {
                exact_routes
                    .drain()
                    .map(
                        |(path, policies): (String, Box<[CompiledRoutePolicy]>)| ExactRouteEntry {
                            path: path.into_boxed_str(),
                            policies,
                        },
                    )
                    .collect::<Vec<ExactRouteEntry>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let prefix_strs: Vec<&str> = prefix_list
            .iter()
            .map(|p: &CompiledRoutePolicy| p.prefix.as_str())
            .collect();
        let (prefix_first_mask, prefix_non_root_min_len, has_root_prefix_route): (
            [u64; 4],
            usize,
            bool,
        ) = build_path_mix_mask(&prefix_strs);
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefix_method_union: u16 = 0;
        for p in prefix_list.iter() {
            if p.prefix.len() < prefix_min_len {
                prefix_min_len = p.prefix.len();
            }
            prefix_method_union |= p.method_mask;
        }
        let mut root_prefix_vec: Vec<CompiledRoutePolicy> = Vec::new();
        let (final_prefix_routes, prefix_csr_offsets): (
            Box<[CompiledRoutePolicy]>,
            Option<Box<[u16; 257]>>,
        ) = if prefix_list.len() > 4 {
            let mut counts: [u16; 256] = [0u16; 256];
            for rule in &prefix_list {
                let pb: &[u8] = rule.prefix.as_bytes();
                if pb.len() >= 2 {
                    counts[usize::from(pb[1])] += 1;
                }
            }
            let mut offsets: [u16; 257] = [0u16; 257];
            for b in 0..256 {
                offsets[b + 1] = offsets[b] + counts[b];
            }
            let mut buckets: Vec<Vec<CompiledRoutePolicy>> = (0..256)
                .map(|b: usize| Vec::with_capacity(usize::from(counts[b])))
                .collect();
            for rule in prefix_list {
                let pb: &[u8] = rule.prefix.as_bytes();
                if pb.len() >= 2 {
                    buckets[usize::from(pb[1])].push(rule);
                } else {
                    root_prefix_vec.push(rule);
                }
            }
            let mut flat: Vec<CompiledRoutePolicy> = Vec::with_capacity(usize::from(offsets[256]));
            for mut bucket in buckets {
                flat.append(&mut bucket);
            }
            (flat.into_boxed_slice(), Some(Box::new(offsets)))
        } else {
            (prefix_list.into_boxed_slice(), None)
        };
        let exempt_strs: Vec<&str> = exempt_prefixes.iter().map(String::as_str).collect();
        let (exempt_first_mask, exempt_non_root_min_len, has_root_exempt): ([u64; 4], usize, bool) =
            build_path_mix_mask(&exempt_strs);
        let mut exempt_min_len: usize = usize::MAX;
        for p in exempt_prefixes.iter() {
            if p.len() < exempt_min_len {
                exempt_min_len = p.len();
            }
        }
        let roles_header_lower: String = config.get_roles_header().trim().to_ascii_lowercase();
        let tenant_header_lower: String = config.get_tenant_header().trim().to_ascii_lowercase();
        let wire_401: Box<[u8]> = build_error_wire(HttpStatus::Unauthorized, RBAC_401_BODY);
        let wire_403: Box<[u8]> = build_error_wire(HttpStatus::Forbidden, RBAC_403_BODY);
        let wire_403_explicit: Box<[u8]> =
            build_error_wire(HttpStatus::Forbidden, RBAC_403_EXPLICIT_BODY);
        Ok(Self {
            role_map,
            role_small,
            role_first_mask,
            role_len_mask,
            role_min_len,
            role_max_len,
            perm_ids,
            exact_routes,
            exact_small,
            exact_first_mask,
            exact_len_mask,
            exact_non_root_min_len,
            has_root_exact_route,
            exact_min_len,
            exact_max_len,
            exact_method_union,
            has_exact_routes,
            prefix_routes: final_prefix_routes,
            prefix_csr_offsets,
            root_prefix_routes: root_prefix_vec.into_boxed_slice(),
            prefix_first_mask,
            prefix_non_root_min_len,
            has_root_prefix_route,
            prefix_min_len,
            prefix_method_union,
            exempt_prefixes,
            exempt_first_mask,
            exempt_non_root_min_len,
            has_root_exempt,
            exempt_min_len,
            mode: config.get_mode(),
            default_policy: config.get_default_policy(),
            roles_header_lower,
            tenant_header_lower,
            wire_401,
            wire_403,
            wire_403_explicit,
            metrics: RbacMetrics::new(),
        })
    }

    /// Looks up compiled role bits using the flat linear table when small, falling back to `role_map`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Trimmed caller role name.
    ///
    /// # Returns
    ///
    /// - `Option<CompiledRoleBits>` - Effective transitive allow/deny bitsets when registered.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn lookup_role(&self, role: &str) -> Option<CompiledRoleBits> {
        let Self {
            role_map,
            role_small,
            role_first_mask,
            role_len_mask,
            role_min_len,
            role_max_len,
            ..
        } = self;
        let rb: &[u8] = role.as_bytes();
        let rlen: usize = rb.len();
        if !role_small.is_empty() {
            if rlen < *role_min_len || rlen > *role_max_len {
                return None;
            }
            for (name, bits) in role_small.iter() {
                if name.len() == rlen && name.as_bytes() == rb {
                    return Some(*bits);
                }
            }
            return None;
        }
        if rlen < *role_min_len
            || rlen > *role_max_len
            || (*role_len_mask & rbac_len_bit(rlen)) == 0
        {
            return None;
        }
        let b0: u8 = rb[0];
        if (role_first_mask[(b0 >> 6) as usize] & (1u64 << (b0 & 63))) == 0 {
            return None;
        }
        role_map.get(role).copied()
    }

    /// Finds the highest-specificity [`CompiledRoutePolicy`] matching `path` and `method_bit`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `u16` - Method bit from [`method_to_bit`].
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRoutePolicy>` - Matched policy, if any.
    #[inline]
    fn match_policy(&self, path: &str, method_bit: u16) -> Option<&CompiledRoutePolicy> {
        let Self {
            exact_routes,
            exact_small,
            exact_first_mask,
            exact_len_mask,
            exact_non_root_min_len,
            has_root_exact_route,
            exact_min_len,
            exact_max_len,
            exact_method_union,
            has_exact_routes,
            prefix_routes,
            prefix_csr_offsets,
            root_prefix_routes,
            prefix_first_mask,
            prefix_non_root_min_len,
            has_root_prefix_route,
            prefix_min_len,
            prefix_method_union,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *has_exact_routes
            && (*exact_method_union & method_bit) != 0
            && plen >= *exact_min_len
            && plen <= *exact_max_len
        {
            if !exact_small.is_empty() {
                for entry in exact_small.iter() {
                    let eb: &[u8] = entry.path.as_bytes();
                    if eb.len() == plen && eb == pb {
                        for policy in entry.policies.iter() {
                            if (policy.method_mask & method_bit) != 0 {
                                return Some(policy);
                            }
                        }
                        break;
                    }
                }
            } else if (*exact_len_mask & rbac_len_bit(plen)) != 0
                && path_mix_may_match(
                    path,
                    exact_first_mask,
                    *exact_non_root_min_len,
                    *has_root_exact_route,
                )
                && let Some(bucket) = exact_routes.get(path)
            {
                for policy in bucket.iter() {
                    if (policy.method_mask & method_bit) != 0 {
                        return Some(policy);
                    }
                }
            }
        }
        if (!prefix_routes.is_empty() || !root_prefix_routes.is_empty())
            && (*prefix_method_union & method_bit) != 0
            && plen >= *prefix_min_len
            && path_mix_may_match(
                path,
                prefix_first_mask,
                *prefix_non_root_min_len,
                *has_root_prefix_route,
            )
        {
            if let Some(offsets) = prefix_csr_offsets {
                if plen >= 2 {
                    let b: usize = usize::from(pb[1]);
                    let start: usize = usize::from(offsets[b]);
                    let end: usize = usize::from(offsets[b + 1]);
                    for policy in &prefix_routes[start..end] {
                        if (policy.method_mask & method_bit) != 0
                            && path_matches_prefix(path, &policy.prefix)
                        {
                            return Some(policy);
                        }
                    }
                }
                for policy in root_prefix_routes.iter() {
                    if (policy.method_mask & method_bit) != 0 {
                        return Some(policy);
                    }
                }
                return None;
            }
            return prefix_routes.iter().find(|policy: &&CompiledRoutePolicy| {
                (policy.method_mask & method_bit) != 0 && path_matches_prefix(path, &policy.prefix)
            });
        }
        None
    }

    /// Extracts effective `(allow, deny, role_count)` from context subject or CSV header with zero allocations.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `(PermissionSet, PermissionSet, usize)` - Aggregated allow bits, deny bits, and caller role count.
    #[inline]
    fn extract_caller_bits(&self, ctx: &Context) -> (PermissionSet, PermissionSet, usize) {
        let Self {
            roles_header_lower, ..
        } = self;
        let mut allow: PermissionSet = PermissionSet::empty();
        let mut deny: PermissionSet = PermissionSet::empty();
        let mut role_count: usize = 0;
        if let Some(subject_arc) = find_attr_ref(ctx.get_attributes(), ATTR_RBAC_SUBJECT_MAP_KEY)
            && let Some(subject) = subject_arc.downcast_ref::<RbacSubject>()
        {
            for raw_role in subject.get_roles() {
                let role: &str = raw_role.trim_ascii();
                if role.is_empty() {
                    continue;
                }
                role_count += 1;
                if let Some(bits) = self.lookup_role(role) {
                    let _: bool = allow.union_in_place(bits.allow);
                    let _: bool = deny.union_in_place(bits.deny);
                }
            }
            return (allow, deny, role_count);
        }
        if let Some(raw_csv) = request_header_trimmed(ctx.get_request(), roles_header_lower) {
            let bytes: &[u8] = raw_csv.as_bytes();
            let len: usize = bytes.len();
            if len == 0 {
                return (allow, deny, 0);
            }
            let first_comma: usize = find_comma_simd(bytes);
            if first_comma == len {
                if let Some(bits) = self.lookup_role(raw_csv) {
                    return (bits.allow, bits.deny, 1);
                }
                return (allow, deny, 1);
            }
            let mut pos: usize = 0;
            let mut end: usize = first_comma;
            loop {
                let role: &str = raw_csv[pos..end].trim_ascii();
                if !role.is_empty() {
                    role_count += 1;
                    if let Some(bits) = self.lookup_role(role) {
                        let _: bool = allow.union_in_place(bits.allow);
                        let _: bool = deny.union_in_place(bits.deny);
                    }
                }
                if end >= len {
                    break;
                }
                pos = end + 1;
                end = pos + find_comma_simd(&bytes[pos..]);
            }
        }
        (allow, deny, role_count)
    }

    /// Evaluates RBAC/ABAC authorization against `ctx` and records telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `RbacDecision` - Authorization outcome.
    #[inline]
    pub(crate) fn evaluate(&self, ctx: &mut Context) -> RbacDecision {
        let Self {
            exempt_prefixes,
            exempt_first_mask,
            exempt_non_root_min_len,
            has_root_exempt,
            exempt_min_len,
            default_policy,
            tenant_header_lower,
            metrics,
            ..
        } = self;
        let decision: RbacDecision = {
            let req: &Request = ctx.get_request();
            let path: &str = req.get_path();
            if !exempt_prefixes.is_empty()
                && path.len() >= *exempt_min_len
                && path_mix_may_match(
                    path,
                    exempt_first_mask,
                    *exempt_non_root_min_len,
                    *has_root_exempt,
                )
                && exempt_prefixes
                    .iter()
                    .any(|prefix: &String| path_matches_prefix(path, prefix))
            {
                RbacDecision::Bypassed
            } else {
                let m_bit: u16 = method_to_bit(req.get_method());
                match self.match_policy(path, m_bit) {
                    None => match *default_policy {
                        DefaultPolicy::Allow => RbacDecision::Bypassed,
                        DefaultPolicy::Deny => {
                            let (_, _, role_count): (PermissionSet, PermissionSet, usize) =
                                self.extract_caller_bits(ctx);
                            if role_count == 0 {
                                RbacDecision::DeniedUnauthenticated
                            } else {
                                RbacDecision::DeniedForbidden
                            }
                        }
                    },
                    Some(policy) => {
                        let (allow_bits, deny_bits, role_count): (
                            PermissionSet,
                            PermissionSet,
                            usize,
                        ) = self.extract_caller_bits(ctx);
                        let needs_auth: bool = policy.require_authenticated
                            || !policy.required_all.is_empty()
                            || !policy.required_any.is_empty();
                        if needs_auth && role_count == 0 {
                            RbacDecision::DeniedUnauthenticated
                        } else {
                            let effective: PermissionSet = allow_bits.difference(deny_bits);
                            if !effective.contains_all(policy.required_all) {
                                if allow_bits.contains_all(policy.required_all) {
                                    RbacDecision::DeniedExplicit
                                } else {
                                    RbacDecision::DeniedForbidden
                                }
                            } else if !policy.required_any.is_empty()
                                && !effective.intersects(policy.required_any)
                            {
                                if allow_bits.intersects(policy.required_any) {
                                    RbacDecision::DeniedExplicit
                                } else {
                                    RbacDecision::DeniedForbidden
                                }
                            } else if !policy.abac.is_empty()
                                && !evaluate_abac_conditions(
                                    &policy.abac,
                                    req,
                                    tenant_header_lower.as_str(),
                                )
                            {
                                RbacDecision::DeniedForbidden
                            } else {
                                RbacDecision::Allowed
                            }
                        }
                    }
                }
            }
        };
        metrics.record(decision);
        store_rbac_decision(ctx, decision);
        decision
    }

    /// Emits a `401` or `403` rejection response using prebuilt HTTP/1.1 wire bytes or H2/H3/HEAD-safe framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    /// - `u8` - Compact rejection code (`1`, `2`, or `3`).
    pub(crate) async fn send_rejection(&self, stream: &mut Stream, ctx: &mut Context, code: u8) {
        let Self {
            wire_401,
            wire_403,
            wire_403_explicit,
            ..
        } = self;
        let is_h11_non_head: bool = ctx.get_request().get_version().is_http1_1()
            && !ctx.get_request().get_method().is_head();
        if is_h11_non_head {
            let wire: &[u8] = match code {
                REJECT_CODE_UNAUTHENTICATED => wire_401,
                REJECT_CODE_EXPLICIT => wire_403_explicit,
                _ => wire_403,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return;
        }
        let (status, body): (HttpStatus, &[u8]) = match code {
            REJECT_CODE_UNAUTHENTICATED => (HttpStatus::Unauthorized, RBAC_401_BODY),
            REJECT_CODE_EXPLICIT => (HttpStatus::Forbidden, RBAC_403_EXPLICIT_BODY),
            _ => (HttpStatus::Forbidden, RBAC_403_BODY),
        };
        ctx.get_mut_response()
            .set_status_code(status.code())
            .set_header(CONTENT_TYPE, RBAC_JSON_CONTENT_TYPE)
            .set_body(body);
        let data: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(data).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
    }
}

/// Inherent implementation of [`RbacPlugin`].
impl RbacPlugin {
    /// Compiles an [`RbacConfig`] into transitive 256-bit role bitsets and route tables.
    ///
    /// # Arguments
    ///
    /// - `RbacConfig` - Source RBAC/ABAC configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RbacError>` - Compiled engine or validation error.
    pub fn compile(config: RbacConfig) -> Result<Self, RbacError> {
        let compiled: CompiledRbac = CompiledRbac::compile(config)?;
        Ok(Self {
            inner: Arc::new(compiled),
        })
    }

    /// Initializes the global [`RbacPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `RbacConfig` - Source RBAC/ABAC configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static Self, RbacError>` - Reference to global plugin or compile error.
    pub fn init(config: RbacConfig) -> Result<&'static Self, RbacError> {
        let compiled: Self = Self::compile(config)?;
        Ok(RBAC_PLUGIN.get_or_init(|| compiled))
    }

    /// Returns the initialized global [`RbacPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        RBAC_PLUGIN.get()
    }

    /// Attaches an authenticated [`RbacSubject`] to `ctx`, reusing any unique keep-alive slot in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    /// - `RbacSubject` - Authenticated caller roles.
    pub fn attach_subject(ctx: &mut Context, subject: RbacSubject) {
        if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_RBAC_SUBJECT_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<RbacSubject>()
        {
            *existing = subject;
            return;
        }
        ctx.set_attribute(ATTR_RBAC_SUBJECT, subject);
    }

    /// Returns the [`RbacDecision`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<RbacDecision>` - Recorded authorization decision.
    pub fn decision(ctx: &Context) -> Option<RbacDecision> {
        find_attr_ref(ctx.get_attributes(), ATTR_RBAC_DECISION_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RbacDecision>())
            .copied()
    }

    /// Returns the compiled effective `(allow, deny)` bitsets for a role name, if registered.
    ///
    /// # Arguments
    ///
    /// - `&str` - Role name.
    ///
    /// # Returns
    ///
    /// - `Option<(PermissionSet, PermissionSet)>` - Effective transitive allow and deny bitsets.
    pub fn role_permissions(&self, role: &str) -> Option<(PermissionSet, PermissionSet)> {
        let Self { inner } = self;
        inner
            .role_map
            .get(role)
            .map(|bits: &CompiledRoleBits| (bits.allow, bits.deny))
    }

    /// Returns the dense permission bit index (`0..256`) assigned to `permission`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Permission identifier.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Bit index when registered.
    pub fn permission_bit(&self, permission: &str) -> Option<usize> {
        let Self { inner } = self;
        inner.perm_ids.get(permission).copied().map(usize::from)
    }

    /// Evaluates RBAC/ABAC authorization against `ctx` and updates 32-stripe telemetry.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `RbacDecision` - Authorization outcome.
    #[inline]
    pub fn evaluate(&self, ctx: &mut Context) -> RbacDecision {
        let Self { inner } = self;
        inner.evaluate(ctx)
    }

    /// Captures a point-in-time snapshot of all 32 telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `RbacMetricsSnapshot` - Aggregated telemetry counts.
    #[inline]
    pub fn stats(&self) -> RbacMetricsSnapshot {
        let Self { inner } = self;
        inner.metrics.snapshot()
    }

    /// Evaluates authorization synchronously, stashing a compact reject code only when blocking.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted (or in `Monitor` mode); `false` when blocking.
    #[inline(always)]
    pub(crate) fn try_authorize_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let decision: RbacDecision = inner.evaluate(ctx);
        if matches!(decision, RbacDecision::Allowed | RbacDecision::Bypassed)
            || inner.mode == RbacMode::Monitor
        {
            return true;
        }
        store_rbac_reject(ctx, reject_code_for_decision(decision));
        false
    }

    /// Emits a `401` or `403` rejection response onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    /// - `u8` - Compact rejection code.
    pub(crate) async fn send_rejection(&self, stream: &mut Stream, ctx: &mut Context, code: u8) {
        let Self { inner } = self;
        inner.send_rejection(stream, ctx, code).await;
    }
}

/// Implements [`ServerHook`] for [`RbacHook`].
impl ServerHook for RbacHook {
    /// Constructs a per-request [`RbacHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously evaluates RBAC/ABAC policies with zero future allocation on allowed/bypassed/monitor traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when permitted; `None` when rejecting in `Block` mode.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = RbacPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.try_authorize_sync(ctx) {
            Some(Status::Continue)
        } else {
            None
        }
    }

    /// Emits prebuilt `401` or `403` responses when authorization rejects a request in `Block` mode.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted, `Status::Reject` when denied.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = RbacPlugin::get() else {
            return Status::Continue;
        };
        if let Some(code) = take_rbac_reject(ctx) {
            plugin.send_rejection(stream, ctx, code).await;
            return Status::Reject;
        }
        if plugin.try_authorize_sync(ctx) {
            return Status::Continue;
        }
        let code: u8 = take_rbac_reject(ctx).unwrap_or(REJECT_CODE_FORBIDDEN);
        plugin.send_rejection(stream, ctx, code).await;
        Status::Reject
    }
}
