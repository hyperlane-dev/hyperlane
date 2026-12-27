/// Enforcement action applied when a GraphQL request violates a configured limit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GraphQlDepthAction {
    /// Reject violating GraphQL requests with a spec-compliant JSON error envelope.
    #[default]
    Block,
    /// Allow the request while stashing violation metadata and emitting diagnostic headers.
    TagOnly,
}

/// Specific DoS or policy violation detected while analyzing a GraphQL payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphQlDepthViolation {
    /// Selection-set nesting depth exceeded `max_depth`.
    MaxDepthExceeded,
    /// Weighted complexity score exceeded `max_complexity`.
    MaxComplexityExceeded,
    /// Field alias count exceeded `max_aliases`.
    MaxAliasesExceeded,
    /// Directive count exceeded `max_directives`.
    MaxDirectivesExceeded,
    /// Root selection-set field count exceeded `max_root_fields`.
    MaxRootFieldsExceeded,
    /// Total field count exceeded `max_total_fields`.
    MaxTotalFieldsExceeded,
    /// JSON batch array length exceeded `max_batch_operations`.
    MaxBatchOperationsExceeded,
    /// Blocked introspection field (`__schema`, `__type`, or `__typename`) was queried.
    IntrospectionBlocked,
    /// Lexical token count exceeded `max_tokens`.
    MaxTokensExceeded,
    /// Raw query or body byte length exceeded `max_query_bytes`.
    MaxQueryBytesExceeded,
    /// Named fragment spread graph contains a cycle.
    CyclicFragmentDetected,
    /// GraphQL query syntax or JSON envelope is malformed.
    MalformedQuery,
}

/// Final per-request policy outcome recorded in [`super::GraphQlDepthSummary`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GraphQlDepthDecision {
    /// Request satisfied all configured GraphQL depth and complexity limits.
    #[default]
    Allowed,
    /// Request was explicitly bypassed via [`super::GraphQlDepthPlugin::bypass_request`].
    Bypassed,
    /// Request targeted a non-GraphQL path, unsupported method, or unsupported content type.
    Skipped,
    /// Request violated a limit and was rejected under [`GraphQlDepthAction::Block`].
    Blocked,
    /// Request violated a limit and was tagged under [`GraphQlDepthAction::TagOnly`].
    Tagged,
    /// Request violated a limit under `monitor_only` dry-run mode without blocking.
    Monitored,
}

/// Validation and lifecycle errors returned when constructing or initializing the GraphQL depth guard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphQlDepthError {
    /// [`super::GraphQlDepthPlugin::init`] was called more than once.
    AlreadyInitialized,
    /// Configured GraphQL endpoint path or prefix was empty, lacked a leading `/`, or contained control bytes.
    InvalidPath(String),
    /// Configured weighted field name was empty, not a valid GraphQL identifier, or had weight `0`.
    InvalidFieldWeight(String),
    /// Configured HTTP rejection status code was not one of `400`, `413`, or `429`.
    InvalidRejectStatus(usize),
    /// Configured `max_query_bytes` was below the minimum allowed threshold.
    InvalidMaxQueryBytes,
    /// Configured `max_batch_operations` was zero.
    InvalidMaxBatchOperations,
}

/// Internal classification of how a GraphQL payload is transported on an incoming HTTP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GraphQlTransportKind {
    /// `POST` with `application/json` (single object or batch array).
    PostJson,
    /// `POST` with `application/graphql` raw query body.
    PostRawGraphQl,
    /// `GET` with `?query=...` URL query parameter.
    GetQueryParam,
}
