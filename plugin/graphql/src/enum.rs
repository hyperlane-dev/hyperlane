use super::*;

/// GraphQL operation type parsed from an incoming document.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OperationKind {
    /// Read-only `query` operation (including shorthand `{ ... }`).
    #[default]
    Query,
    /// State-mutating `mutation` operation (`POST` only).
    Mutation,
}

/// Cached argument value AST preserving `$variable` slots across repeated query executions.
#[derive(Clone, Debug)]
pub(crate) enum CachedArgValue {
    /// Pre-evaluated static JSON value containing no variable references.
    Static(Value),
    /// Named `$variable` reference resolved from the request variables map.
    Var(String),
    /// List literal containing at least one nested variable reference.
    Array(Vec<CachedArgValue>),
    /// Input object literal containing at least one nested variable reference.
    Object(Vec<(String, CachedArgValue)>),
}
