use super::*;

/// Tenant metadata entry stored in the registry or returned by [`TenantResolver`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TenantRecord {
    /// Unique tenant identifier.
    pub(crate) id: String,
    /// Current lifecycle status.
    #[get(type(copy))]
    pub(crate) status: TenantStatus,
    /// Optional subscription tier or plan label (for example `"enterprise"`).
    pub(crate) plan: String,
}

/// Resolved tenant context attached to Hyperlane [`Context`] under [`ATTR_TENANT_CONTEXT`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct TenantContext {
    /// Active tenant identifier.
    pub(crate) tenant_id: String,
    /// Plan/tier label from the matched [`TenantRecord`].
    pub(crate) plan: String,
    /// Extraction mechanism that identified this tenant.
    #[get(type(copy))]
    pub(crate) source: TenantSource,
}

/// Configuration for [`TenantPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TenantConfig {
    /// Header name checked for tenant ID (empty disables header extraction).
    pub(crate) header_name: String,
    /// Optional base domain for subdomain extraction (for example `"example.com"`).
    pub(crate) base_domain: Option<String>,
    /// Optional path prefix for path extraction (for example `"/t"`).
    pub(crate) path_prefix: Option<String>,
    /// Optional default tenant ID used when no extraction source matched.
    pub(crate) default_tenant: Option<String>,
    /// When `true`, extracted tenant IDs must exist in the static registry or custom resolver.
    #[get(type(copy))]
    pub(crate) require_known: bool,
    /// Static registered tenants.
    pub(crate) tenants: Vec<TenantRecord>,
    /// Path prefixes exempt from tenant resolution (for example `"/healthz"`).
    pub(crate) exempt_prefixes: Vec<String>,
}

/// Compact payload for one static tenant in the small linear table (split from keys for cache density).
pub(crate) struct SmallTenantVal {
    /// Lifecycle status.
    pub(crate) status: TenantStatus,
    /// Subscription plan label.
    pub(crate) plan: Box<str>,
    /// Prebuilt `Arc<TenantContext>` array per [`TenantSource`] when active.
    pub(crate) prebuilt: Option<[ArcAnySendSync; 4]>,
}

/// Keep-alive reusable attribute slot tracking a pending synchronous tenant rejection.
pub(crate) struct PendingTenantRejectSlot {
    /// Atomic rejection kind code (`0` = none, `1` = missing, `2` = unknown, `3` = suspended).
    pub(crate) kind: AtomicU8,
}

/// Compiled multi-tenant resolution engine backing [`TenantHook`].
pub struct TenantPlugin {
    /// Retained configuration.
    pub(crate) config: TenantConfig,
    /// Lowercased extraction header name.
    pub(crate) header_lower: String,
    /// Lowercased `.base_domain` suffix for zero-alloc subdomain matching.
    pub(crate) dot_base_domain: Option<String>,
    /// Normalized path extraction prefix.
    pub(crate) normalized_path_prefix: Option<String>,
    /// Compact 64-bit folded prefilter mask over byte 1 (`b & 63`) of non-root exempt prefixes.
    pub(crate) exempt_first_mask: u64,
    /// Whether a root `"/"` exempt prefix exists.
    pub(crate) has_root_exempt: bool,
    /// Minimum byte length among exempt prefixes (`usize::MAX` when empty).
    pub(crate) min_exempt_prefix_len: usize,
    /// Normalized exempt prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// Contiguous small static tenant IDs (`len <= TENANT_SMALL_MAX`) packed for single-cache-line scanning.
    pub(crate) tenants_small_ids: Box<[Box<str>]>,
    /// 64-bit length prefilter bitmask over `tenants_small_ids` (`1 << (len - 1)` for `len <= 64`).
    pub(crate) tenants_small_len_mask: u64,
    /// 64-bit folded first-byte prefilter bitmask over `tenants_small_ids` (`1 << (b0 & 63)`).
    pub(crate) tenants_small_first_mask: u64,
    /// Parallel small static tenant metadata aligned with `tenants_small_ids`.
    pub(crate) tenants_small_vals: Box<[SmallTenantVal]>,
    /// `XxHash3_64` static tenant directory (used when count `> TENANT_SMALL_MAX`).
    pub(crate) registry: HashMapXxHash3_64<String, TenantRecord>,
    /// Pre-allocated `Arc<TenantContext>` per active tenant for each [`TenantSource`] variant.
    pub(crate) prebuilt_contexts: HashMapXxHash3_64<String, [ArcAnySendSync; 4]>,
    /// Optional custom dynamic resolver.
    pub(crate) resolver: Option<Arc<dyn TenantResolver>>,
    /// Prebuilt `400 Bad Request` wire bytes.
    pub(crate) missing_wire: Vec<u8>,
    /// Prebuilt `404 Not Found` wire bytes.
    pub(crate) unknown_wire: Vec<u8>,
    /// Prebuilt `403 Forbidden` wire bytes.
    pub(crate) suspended_wire: Vec<u8>,
}

/// Opt-in request middleware resolving tenant identity and enforcing isolation.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-98)]
pub struct TenantHook;
