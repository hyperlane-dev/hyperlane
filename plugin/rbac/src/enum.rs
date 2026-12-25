/// Enforcement mode controlling whether authorization denials block requests or only log telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RbacMode {
    /// Rejects unauthorized requests with HTTP `401` or `403` and halts downstream hooks.
    #[default]
    Block,
    /// Records telemetry and attaches [`RbacDecision`] without rejecting requests.
    Monitor,
}

/// Fallback policy applied when no route policy matches the incoming request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DefaultPolicy {
    /// Permits unmatched routes as [`RbacDecision::Bypassed`].
    #[default]
    Allow,
    /// Denies unmatched routes unless explicitly authorized (zero-trust default deny).
    Deny,
}

/// Outcome produced by evaluating an HTTP request against a compiled [`crate::RbacPlugin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RbacDecision {
    /// Request satisfied all required role permissions and ABAC predicates.
    Allowed,
    /// Request lacked authentication roles required by the matched policy (`401`).
    DeniedUnauthenticated,
    /// Request lacked required permissions or failed an ABAC condition (`403`).
    DeniedForbidden,
    /// Request carried an explicit deny permission overriding allow (`403`).
    DeniedExplicit,
    /// Request matched an exempt prefix or unmatched default-allow route.
    Bypassed,
}

/// Compilation errors returned by [`crate::RbacPlugin::compile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RbacError {
    /// More than [`crate::MAX_RBAC_PERMISSIONS`] distinct permissions were declared.
    TooManyPermissions,
    /// A role definition specified an empty or whitespace-only name.
    EmptyRoleName,
    /// A role or route policy specified an empty or whitespace-only permission name.
    EmptyPermission,
    /// A route policy specified an empty or whitespace-only path.
    EmptyRoutePath,
}

/// Attribute-based access control (ABAC) predicate evaluated alongside bitset RBAC permissions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AbacCondition {
    /// Requires the named request header (case-insensitive) to equal `expected`.
    HeaderEquals {
        /// Request header name.
        header: String,
        /// Expected trimmed header value.
        expected: String,
    },
    /// Requires the named query parameter to equal `expected`.
    QueryEquals {
        /// Query parameter key.
        key: String,
        /// Expected query parameter value.
        expected: String,
    },
    /// Requires the configured tenant header to equal `expected`.
    TenantMatches {
        /// Expected tenant identifier.
        expected: String,
    },
    /// Requires the zero-based URL path segment at `param_index` to match the named request header.
    PathParamMatchesHeader {
        /// Zero-based non-empty path segment index (e.g., `1` for `{id}` in `/users/{id}`).
        param_index: usize,
        /// Request header carrying the authenticated subject identifier.
        header: String,
    },
}

/// Precompiled zero-allocation representation of [`AbacCondition`].
#[derive(Clone, Debug)]
pub(crate) enum CompiledAbacCondition {
    /// Lowercased header name paired with expected value.
    HeaderEquals {
        /// Pre-lowercased request header name.
        header_lower: String,
        /// Expected trimmed value.
        expected: String,
    },
    /// Query key paired with expected value.
    QueryEquals {
        /// Exact query key.
        key: String,
        /// Expected value.
        expected: String,
    },
    /// Expected tenant identifier compared against the compiled tenant header.
    TenantMatches {
        /// Expected tenant value.
        expected: String,
    },
    /// Zero-based path segment index paired with pre-lowercased header name.
    PathParamMatchesHeader {
        /// Zero-based path segment index.
        param_index: usize,
        /// Pre-lowercased request header name.
        header_lower: String,
    },
}
