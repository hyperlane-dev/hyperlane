use super::*;

/// Declarative definition of one upstream backend in a sticky-session pool.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct StickyBackend {
    /// Unique ASCII backend identifier (`[a-zA-Z0-9_-]`, 1..=64 bytes).
    pub(crate) id: String,
    /// Relative traffic weight (`1..=1000`, default `1`).
    #[get(type(copy))]
    pub(crate) weight: u16,
    /// Initial health status (default `true`).
    #[get(type(copy))]
    pub(crate) healthy: bool,
    /// Initial drain status (default `false`; draining backends stop accepting new assignments).
    #[get(type(copy))]
    pub(crate) draining: bool,
}

/// Declarative configuration compiled into an immutable zero-allocation [`StickySessionEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct StickySessionConfig {
    /// Global enable toggle; when `false`, hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Dry-run mode: evaluates cookies and records summary/telemetry/diagnostic header without mutating headers or issuing `Set-Cookie`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Upstream backend pool participating in consistent-hash affinity selection.
    pub(crate) backends: Vec<StickyBackend>,
    /// Primary HMAC-SHA256 signing and verification key (`>= 16` bytes).
    pub(crate) primary_key: Vec<u8>,
    /// Optional secondary HMAC-SHA256 verification key for zero-downtime key rotation (`>= 16` bytes).
    #[get(type(clone))]
    pub(crate) secondary_key: Option<Vec<u8>>,
    /// Sticky affinity cookie name (default `"hl_sticky"`).
    pub(crate) cookie_name: String,
    /// Cookie `Path` attribute (default `"/"`).
    pub(crate) cookie_path: String,
    /// Optional cookie `Domain` attribute (`None` for host-only cookies, required for `__Host-`).
    #[get(type(clone))]
    pub(crate) cookie_domain: Option<String>,
    /// Cookie lifetime (`Max-Age`) in seconds (`>= 1`, default `3600`).
    #[get(type(copy))]
    pub(crate) ttl_secs: u64,
    /// Sliding renewal window in seconds (`0` disables renewal; must be `< ttl_secs`).
    #[get(type(copy))]
    pub(crate) renew_window_secs: u64,
    /// Emits `HttpOnly` on issued `Set-Cookie` headers (default `true`).
    #[get(type(copy))]
    pub(crate) http_only: bool,
    /// Emits `Secure` on issued `Set-Cookie` headers (default `true`).
    #[get(type(copy))]
    pub(crate) secure: bool,
    /// `SameSite` policy emitted on issued `Set-Cookie` headers (default `StickySameSite::Lax`).
    #[get(type(copy))]
    pub(crate) same_site: StickySameSite,
    /// Whether existing valid cookies stay pinned to healthy draining backends (default `true`).
    #[get(type(copy))]
    pub(crate) allow_draining_affinity: bool,
    /// Whether to inject the selected backend ID into the request headers (default `true`).
    #[get(type(copy))]
    pub(crate) inject_upstream_header: bool,
    /// Request header name receiving the resolved upstream backend ID (default `"x-upstream-backend"`).
    pub(crate) upstream_header: String,
    /// Fallback affinity hashing strategy when no valid cookie is present.
    pub(crate) fallback: AffinityFallback,
    /// Exact request paths excluded from sticky session processing.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from sticky session processing.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Whether the response hook merges `Cookie` into the `Vary` header (default `true`).
    #[get(type(copy))]
    pub(crate) emit_vary_cookie: bool,
    /// Whether to emit the diagnostic response header (default `false`).
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// Diagnostic response header name (default `"x-sticky-session-action"`).
    pub(crate) diagnostic_header: String,
}

/// Per-request sticky session affinity summary stashed in [`Context`] under [`STICKY_SESSION_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct StickySessionSummary {
    /// Final sticky affinity action taken for this request.
    #[get(type(copy))]
    pub(crate) action: StickySessionAction,
    /// Failover reason when an incoming cookie could not be honored.
    #[get(type(copy))]
    pub(crate) failover_reason: StickyFailoverReason,
    /// Selected upstream backend identifier (empty when bypassed or no healthy backend exists).
    pub(crate) backend_id: String,
    /// Expiration Unix epoch timestamp (seconds) of the active or newly scheduled sticky cookie.
    #[get(type(copy))]
    pub(crate) expires_at_unix_secs: u64,
    /// Whether a fresh or renewed `Set-Cookie` header was scheduled for the response.
    #[get(type(copy))]
    pub(crate) cookie_issued: bool,
    /// Whether the incoming cookie was verified with the secondary rotation key.
    #[get(type(copy))]
    pub(crate) key_rotated: bool,
    /// Whether `monitor_only` prevented mutating request/response headers.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`StickySessionEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct StickySessionStats {
    /// Total requests inspected by the request phase.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed due to disabled config or excluded path/prefix.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Requests served via valid pinned sticky cookies (including renewals and key rotations).
    #[get(type(copy))]
    pub(crate) pinned_hits: u64,
    /// Requests assigned a fresh backend without an incoming sticky cookie.
    #[get(type(copy))]
    pub(crate) new_assignments: u64,
    /// Requests that failed over due to invalid/expired cookie or unhealthy/removed backend.
    #[get(type(copy))]
    pub(crate) failovers: u64,
    /// Valid pinned cookies refreshed via the sliding renewal window.
    #[get(type(copy))]
    pub(crate) renewals: u64,
    /// Valid pinned cookies verified with the secondary key and rotated to the primary key.
    #[get(type(copy))]
    pub(crate) key_rotations: u64,
    /// Incoming cookies rejected for malformed syntax or HMAC mismatch.
    #[get(type(copy))]
    pub(crate) invalid_cookies: u64,
    /// Incoming cookies rejected for expiration.
    #[get(type(copy))]
    pub(crate) expired_cookies: u64,
    /// Requests encountering zero healthy upstream backends.
    #[get(type(copy))]
    pub(crate) no_healthy_backend: u64,
    /// `Set-Cookie` headers emitted by the response hook.
    #[get(type(copy))]
    pub(crate) cookies_issued: u64,
    /// Responses where `Vary: Cookie` was set or merged.
    #[get(type(copy))]
    pub(crate) vary_headers_merged: u64,
    /// Observations recorded while `monitor_only` was active.
    #[get(type(copy))]
    pub(crate) monitor_observations: u64,
}

/// Monotonic wall-clock anchor avoiding repeated `SystemTime::now()` syscalls per request.
pub(crate) struct StickyClockAnchor {
    /// Monotonic baseline captured once at anchor initialization.
    pub(crate) instant: Instant,
    /// Unix epoch timestamp in seconds captured at `instant`.
    pub(crate) unix_secs: u64,
}

/// Zero-allocation evaluation output avoiding `String` allocation on keep-alive summary reuse.
#[derive(Clone, Copy)]
pub(crate) struct EvaluatedSticky {
    /// Final sticky affinity action.
    pub(crate) action: StickySessionAction,
    /// Failover classification when an incoming cookie was not honored.
    pub(crate) failover_reason: StickyFailoverReason,
    /// Selected backend index, or `None` when bypassed or pool exhausted.
    pub(crate) backend_idx: Option<u16>,
    /// Active or newly issued cookie expiration Unix seconds.
    pub(crate) expires_at_unix_secs: u64,
    /// Whether a `Set-Cookie` header was scheduled.
    pub(crate) cookie_issued: bool,
    /// Whether secondary key verification triggered key rotation.
    pub(crate) key_rotated: bool,
    /// Whether `monitor_only` suppressed mutations.
    pub(crate) monitor_only: bool,
    /// Compact response-phase instruction plan.
    pub(crate) plan: PendingStickyResponsePlan,
}

/// Precomputed FIPS 180-4 SHA-256 inner and outer HMAC block midstates.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HmacSha256Midstate {
    /// SHA-256 state after compressing the 64-byte `key ^ 0x36` inner pad block.
    pub(crate) inner_state: [u32; 8],
    /// SHA-256 state after compressing the 64-byte `key ^ 0x5C` outer pad block.
    pub(crate) outer_state: [u32; 8],
}

/// Compiled runtime slot for one configured upstream backend.
pub(crate) struct CompiledBackend {
    /// Backend identifier string.
    pub(crate) id: Box<str>,
    /// Precomputed 64-bit WYHASH of `id` for Rendezvous consistent hashing.
    pub(crate) id_hash: u64,
    /// Configured relative weight (`1..=1000`).
    pub(crate) weight: u32,
    /// Live lock-free health and drain bitflags (`BACKEND_FLAG_HEALTHY | BACKEND_FLAG_DRAINING`).
    pub(crate) flags: AtomicU8,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across workers.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct StickyTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Pinned cookie hits.
    pub(crate) pinned_hits: AtomicU64,
    /// New consistent-hash assignments.
    pub(crate) new_assignments: AtomicU64,
    /// Failover assignments.
    pub(crate) failovers: AtomicU64,
    /// Sliding-window renewals.
    pub(crate) renewals: AtomicU64,
    /// Secondary-to-primary key rotations.
    pub(crate) key_rotations: AtomicU64,
    /// Malformed or tampered cookies.
    pub(crate) invalid_cookies: AtomicU64,
    /// Expired cookies.
    pub(crate) expired_cookies: AtomicU64,
    /// Zero-healthy-backend occurrences.
    pub(crate) no_healthy_backend: AtomicU64,
    /// Emitted `Set-Cookie` headers.
    pub(crate) cookies_issued: AtomicU64,
    /// Merged `Vary: Cookie` headers.
    pub(crate) vary_headers_merged: AtomicU64,
    /// Monitor-only dry-run observations.
    pub(crate) monitor_observations: AtomicU64,
}

/// Keep-alive reusable response-phase plan stashed in [`Context`] to avoid re-reading summary strings.
#[derive(Clone, Copy, Default)]
pub(crate) struct PendingStickyResponsePlan {
    /// Whether this request was bypassed (response phase does zero work).
    pub(crate) bypassed: bool,
    /// Whether the response phase must emit a `Set-Cookie` header.
    pub(crate) emit_cookie: bool,
    /// Target backend slot index when `emit_cookie` is `true`.
    pub(crate) backend_idx: u16,
    /// Target cookie expiration Unix seconds when `emit_cookie` is `true`.
    pub(crate) exp_unix_secs: u64,
    /// Final action for optional diagnostic header emission.
    pub(crate) action: StickySessionAction,
}

/// Borrowed sticky-session headers extracted in a single pass over incoming request headers.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedStickyHeaders<'a> {
    /// Borrowed value of the target sticky cookie if found in any `Cookie` header.
    pub(crate) cookie_value: Option<&'a str>,
    /// Borrowed value of the fallback affinity request header if configured and present.
    pub(crate) fallback_header: Option<&'a str>,
}

/// Shared immutable state backing [`StickySessionEngine`].
pub(crate) struct StickySessionEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Monitor-only dry-run toggle.
    pub(crate) monitor_only: bool,
    /// Compiled upstream backends with live atomic health/drain flags.
    pub(crate) backends: Box<[CompiledBackend]>,
    /// Fast ID-to-index lookup map used when `backends.len() > BACKEND_SMALL_MAX`.
    pub(crate) backend_index: Option<HashMapXxHash3_64<String, usize>>,
    /// Precomputed 256-slot steady-state consistent bucket table for `O(1)` selection.
    pub(crate) steady_buckets: Box<[u16; CONSISTENT_BUCKET_COUNT]>,
    /// Whether `steady_buckets` contains at least one eligible backend.
    pub(crate) steady_has_eligible: bool,
    /// Generation counter incremented on every dynamic `set_backend_health` / `set_backend_draining` mutation (`0` = initial steady state).
    pub(crate) pool_state_epoch: AtomicU64,
    /// Whether all backend weights are equal (enables 3-instruction unweighted HRW fallback).
    pub(crate) uniform_weights: bool,
    /// Precomputed HMAC-SHA256 midstate for the primary signing key.
    pub(crate) primary_hmac: HmacSha256Midstate,
    /// Optional precomputed HMAC-SHA256 midstate for the secondary rotation verification key.
    pub(crate) secondary_hmac: Option<HmacSha256Midstate>,
    /// Target cookie name.
    pub(crate) cookie_name: Box<str>,
    /// Prebuilt static `Set-Cookie` attribute suffix (`"; Max-Age=...; Path=...; ..."`).
    pub(crate) set_cookie_attrs: Box<str>,
    /// Cookie lifetime in seconds.
    pub(crate) ttl_secs: u64,
    /// Sliding renewal window in seconds.
    pub(crate) renew_window_secs: u64,
    /// Whether existing valid cookies stay pinned to healthy draining backends.
    pub(crate) allow_draining_affinity: bool,
    /// Whether to inject the resolved backend ID into request headers.
    pub(crate) inject_upstream_header: bool,
    /// Lowercased upstream affinity header name.
    pub(crate) upstream_header_lower: Box<str>,
    /// Compiled fallback affinity strategy.
    pub(crate) fallback: CompiledAffinityFallback,
    /// Monotonic atomic counter for round-robin / anonymous fallback selection.
    pub(crate) rr_counter: AtomicU64,
    /// Fast flag indicating whether any path exclusion rules exist.
    pub(crate) has_exclusions: bool,
    /// Small linear exact excluded path list (`len <= EXCLUDED_SMALL_MAX`).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// Exact excluded path hash set (`len > EXCLUDED_SMALL_MAX`).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of exact excluded paths.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Minimum exact excluded path byte length.
    pub(crate) min_excluded_len: usize,
    /// Maximum exact excluded path byte length.
    pub(crate) max_excluded_len: usize,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of non-root excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Whether a root `"/"` excluded prefix exists.
    pub(crate) has_root_excluded_prefix: bool,
    /// Minimum excluded prefix byte length.
    pub(crate) min_excluded_prefix_len: usize,
    /// Whether to merge `Cookie` into response `Vary`.
    pub(crate) emit_vary_cookie: bool,
    /// Whether to emit the diagnostic response header.
    pub(crate) emit_diagnostic_header: bool,
    /// Lowercased diagnostic response header name.
    pub(crate) diagnostic_header: Box<str>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[StickyTelemetryStripe; TELEMETRY_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation sticky-session engine.
#[derive(Clone)]
pub struct StickySessionEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<StickySessionEngineInner>,
}

/// Zero-sized namespace exposing [`StickySessionPlugin`] lifecycle, context access, and telemetry APIs.
pub struct StickySessionPlugin;

/// Auto-registered request middleware (`order = -160`) enforcing HMAC-signed consistent-hash sticky upstream affinity.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-160)]
pub struct StickySessionRequestHook;

/// Auto-registered response middleware (`order = -6`) emitting signed `Set-Cookie`, `Vary: Cookie`, and optional diagnostic headers.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-6)]
pub struct StickySessionResponseHook;
