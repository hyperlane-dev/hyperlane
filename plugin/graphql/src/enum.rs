/// GraphQL operation type parsed from an incoming document.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OperationKind {
    /// Read-only `query` operation (including shorthand `{ ... }`).
    #[default]
    Query,
    /// State-mutating `mutation` operation (`POST` only).
    Mutation,
}
