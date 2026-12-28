use super::*;

/// Fixed-width 256-bit zero-heap permission bitset enabling 4-instruction `O(1)` authorization checks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PermissionSet {
    /// Four 64-bit bitmask words storing permissions `0..256`.
    pub(crate) words: [u64; 4],
}

/// Authenticated subject roles attached to a Hyperlane [`Context`] attribute.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RbacSubject {
    /// Role identifiers assigned to the caller.
    pub(crate) roles: Vec<String>,
}

/// Role hierarchy node declaring inherited parent roles, allowed permissions, and explicit denies.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RoleDefinition {
    /// Unique role name (for example `"admin"` or `"viewer"`).
    pub(crate) name: String,
    /// Parent roles whose allow and deny permissions are inherited transitively.
    pub(crate) inherits: Vec<String>,
    /// Permissions directly granted by this role.
    pub(crate) allow: Vec<String>,
    /// Permissions explicitly denied by this role (deny overrides allow transitively).
    pub(crate) deny: Vec<String>,
}

/// Route-scoped authorization rule combining path/method targeting, bitset permissions, and ABAC guards.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RoutePolicy {
    /// Target route path (exact match when `is_prefix` is `false`, segment-bounded prefix when `true`).
    pub(crate) path: String,
    /// Matches segment-bounded subpaths when `true`; exact path only when `false`.
    #[get(type(copy))]
    pub(crate) is_prefix: bool,
    /// Bitmask of HTTP methods guarded by this policy (defaults to [`METHOD_ANY`]).
    #[get(type(copy))]
    pub(crate) method_mask: u16,
    /// Permissions that the caller must ALL hold (`contains_all`).
    pub(crate) required_permissions: Vec<String>,
    /// Permissions of which the caller must hold AT LEAST ONE (`intersects`) when non-empty.
    pub(crate) any_permissions: Vec<String>,
    /// Rejects unauthenticated callers (zero resolved roles) even when permission lists are empty.
    #[get(type(copy))]
    pub(crate) require_authenticated: bool,
    /// ABAC context predicates that must all pass alongside RBAC permissions.
    pub(crate) abac_conditions: Vec<AbacCondition>,
}

/// Top-level configuration for [`RbacPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RbacConfig {
    /// Role definitions forming an arbitrary (cycle-safe) inheritance graph.
    pub(crate) roles: Vec<RoleDefinition>,
    /// Route authorization policies compiled into an `O(1)` exact table and sorted prefix list.
    pub(crate) routes: Vec<RoutePolicy>,
    /// Segment-bounded path prefixes bypassing authorization completely.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Enforcement mode (`Block` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: RbacMode,
    /// Fallback behavior for requests matching no route policy (`Allow` or `Deny`).
    #[get(type(copy))]
    pub(crate) default_policy: DefaultPolicy,
    /// Request header carrying comma-separated role names when no [`RbacSubject`] attribute is set.
    pub(crate) roles_header: String,
    /// Request header carrying the tenant identifier for [`AbacCondition::TenantMatches`].
    pub(crate) tenant_header: String,
}

/// Point-in-time snapshot of 32-stripe cache-line-isolated RBAC telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct RbacMetricsSnapshot {
    /// Total requests explicitly authorized by a matched policy.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests denied due to missing authentication roles (`401`).
    #[get(type(copy))]
    pub(crate) denied_unauthenticated: u64,
    /// Total requests denied due to missing permissions or failed ABAC guards (`403`).
    #[get(type(copy))]
    pub(crate) denied_forbidden: u64,
    /// Total requests denied by an explicit deny permission overriding allow (`403`).
    #[get(type(copy))]
    pub(crate) denied_explicit: u64,
    /// Total requests bypassed via exempt prefix or default-allow unmatched route.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Compiled thread-safe RBAC/ABAC authorization engine backed by transitive 256-bit permission bitsets.
#[derive(Clone)]
pub struct RbacPlugin {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<CompiledRbac>,
}

/// Opt-in request middleware enforcing RBAC/ABAC authorization policies at priority `-89`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-89)]
pub struct RbacHook;

/// Precompiled transitive allow and deny bitsets for a single role.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CompiledRoleBits {
    /// Effective allow bitset after transitive DAG closure.
    pub(crate) allow: PermissionSet,
    /// Effective deny bitset after transitive DAG closure.
    pub(crate) deny: PermissionSet,
}

/// Precompiled route authorization rule stored inside exact or prefix lookup tables.
#[derive(Clone, Debug)]
pub(crate) struct CompiledRoutePolicy {
    /// Normalized segment-bounded prefix (empty for exact routes).
    pub(crate) prefix: String,
    /// Guarded HTTP method bitmask.
    pub(crate) method_mask: u16,
    /// Bitset of permissions all required by this policy.
    pub(crate) required_all: PermissionSet,
    /// Bitset of permissions of which at least one is required (empty if unused).
    pub(crate) required_any: PermissionSet,
    /// Whether authentication is required even if permission bitsets are empty.
    pub(crate) require_authenticated: bool,
    /// Compiled ABAC predicates evaluated on matching requests.
    pub(crate) abac: Box<[CompiledAbacCondition]>,
}

/// Cache-line-isolated telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct RbacMetricStripe {
    /// Authorized request count on this stripe.
    pub(crate) allowed: AtomicU64,
    /// Unauthenticated denial count (`401`) on this stripe.
    pub(crate) denied_unauthenticated: AtomicU64,
    /// Forbidden denial count (`403`) on this stripe.
    pub(crate) denied_forbidden: AtomicU64,
    /// Explicit-deny override count (`403`) on this stripe.
    pub(crate) denied_explicit: AtomicU64,
    /// Bypassed request count on this stripe.
    pub(crate) bypassed: AtomicU64,
}

/// 32-stripe cache-line-isolated RBAC telemetry table.
pub(crate) struct RbacMetrics {
    /// Fixed 32-stripe aligned atomic counters.
    pub(crate) stripes: Box<[RbacMetricStripe; RBAC_METRIC_STRIPES]>,
}

/// Shared compiled state of [`RbacPlugin`].
pub(crate) struct CompiledRbac {
    /// `O(1)` role-name to transitive effective allow/deny bitset table.
    pub(crate) role_map: HashMapXxHash3_64<String, CompiledRoleBits>,
    /// Compact flat role table scanned linearly when `role_map.len() <= SMALL_ROLE_LINEAR_LIMIT`.
    pub(crate) role_small: Box<[(Box<str>, CompiledRoleBits)]>,
    /// 256-bit first-byte prefilter mask across all registered role names.
    pub(crate) role_first_mask: [u64; 4],
    /// 64-bit saturating length bitmask across all registered role names.
    pub(crate) role_len_mask: u64,
    /// Minimum byte length among registered role names (`usize::MAX` when empty).
    pub(crate) role_min_len: usize,
    /// Maximum byte length among registered role names.
    pub(crate) role_max_len: usize,
    /// `O(1)` permission-name to dense bit index table (`0..256`).
    pub(crate) perm_ids: HashMapXxHash3_64<String, u16>,
    /// `O(1)` exact-path route policy table.
    pub(crate) exact_routes: HashMapXxHash3_64<String, Box<[CompiledRoutePolicy]>>,
    /// Compact flat exact-path route table scanned linearly when `exact_routes.len() <= SMALL_EXACT_ROUTE_LINEAR_LIMIT`.
    pub(crate) exact_small: Box<[ExactRouteEntry]>,
    /// 256-bit mixed prefilter mask over non-root exact routes.
    pub(crate) exact_first_mask: [u64; 4],
    /// 64-bit saturating length bitmask across exact routes.
    pub(crate) exact_len_mask: u64,
    /// Minimum byte length among non-root exact routes (`usize::MAX` when empty).
    pub(crate) exact_non_root_min_len: usize,
    /// Whether root `"/"` is registered in exact routes.
    pub(crate) has_root_exact_route: bool,
    /// Minimum byte length among exact route paths (`usize::MAX` when empty).
    pub(crate) exact_min_len: usize,
    /// Maximum byte length among exact route paths.
    pub(crate) exact_max_len: usize,
    /// Bitwise union of `method_mask` across all exact route policies.
    pub(crate) exact_method_union: u16,
    /// Cached flag skipping exact-route lookup when no exact policies exist.
    pub(crate) has_exact_routes: bool,
    /// Longest-first sorted segment-bounded prefix route policies (or CSR-bucketed when `prefix_csr_offsets` is `Some`).
    pub(crate) prefix_routes: Box<[CompiledRoutePolicy]>,
    /// Optional 256-bucket CSR boundary offsets partitioning non-root `prefix_routes` by `prefix[1]`.
    pub(crate) prefix_csr_offsets: Option<Box<[u16; 257]>>,
    /// Root `"/"` prefix route policies evaluated after CSR-bucketed rules when `prefix_csr_offsets` is `Some`.
    pub(crate) root_prefix_routes: Box<[CompiledRoutePolicy]>,
    /// 256-bit mixed prefilter mask over non-root prefix routes.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Minimum byte length among non-root prefix routes (`usize::MAX` when empty).
    pub(crate) prefix_non_root_min_len: usize,
    /// Whether a root `"/"` prefix route policy is present.
    pub(crate) has_root_prefix_route: bool,
    /// Minimum byte length among prefix route paths (`usize::MAX` when empty).
    pub(crate) prefix_min_len: usize,
    /// Bitwise union of `method_mask` across all prefix route policies.
    pub(crate) prefix_method_union: u16,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// 256-bit mixed prefilter mask over non-root exempt prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Minimum byte length among non-root exempt prefixes (`usize::MAX` when empty).
    pub(crate) exempt_non_root_min_len: usize,
    /// Whether a root `"/"` exempt prefix is present.
    pub(crate) has_root_exempt: bool,
    /// Minimum byte length among exempt path prefixes (`usize::MAX` when empty).
    pub(crate) exempt_min_len: usize,
    /// Enforcement mode (`Block` or `Monitor`).
    pub(crate) mode: RbacMode,
    /// Fallback policy for unmatched routes.
    pub(crate) default_policy: DefaultPolicy,
    /// Lowercased request header name carrying CSV roles.
    pub(crate) roles_header_lower: String,
    /// Lowercased request header name carrying tenant identifier.
    pub(crate) tenant_header_lower: String,
    /// Prebuilt HTTP/1.1 `401 Unauthorized` wire response.
    pub(crate) wire_401: Box<[u8]>,
    /// Prebuilt HTTP/1.1 `403 Forbidden` wire response.
    pub(crate) wire_403: Box<[u8]>,
    /// Prebuilt HTTP/1.1 `403 Forbidden` explicit-deny wire response.
    pub(crate) wire_403_explicit: Box<[u8]>,
    /// 32-stripe atomic telemetry table.
    pub(crate) metrics: RbacMetrics,
}

/// Flat exact-path route bucket entry stored in `exact_small` to avoid hashing on small route tables.
pub(crate) struct ExactRouteEntry {
    /// Exact normalized route path.
    pub(crate) path: Box<str>,
    /// Compiled policies registered for this exact path.
    pub(crate) policies: Box<[CompiledRoutePolicy]>,
}

/// Keep-alive reusable attribute slot carrying a staged synchronous RBAC rejection code.
#[derive(Clone)]
pub(crate) struct RbacRejectSlot {
    /// Whether an RBAC rejection is pending async wire flush in [`RbacHook::handle`].
    pub(crate) pending: bool,
    /// Compact rejection code (`1`, `2`, or `3`).
    pub(crate) code: u8,
}
