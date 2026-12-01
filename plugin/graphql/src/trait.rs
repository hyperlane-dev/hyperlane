use super::*;

/// Resolver trait for a single top-level GraphQL query or mutation root field.
pub trait GraphqlResolver: Send + Sync + 'static {
    /// Resolves a GraphQL root field given its parsed selection arguments and variables.
    ///
    /// # Arguments
    ///
    /// - `&GraphqlFieldArgs` - Parsed field arguments and variable bindings.
    ///
    /// # Returns
    ///
    /// - `Result<Value, String>` - Resolved JSON value or GraphQL execution error message.
    fn resolve(&self, args: &GraphqlFieldArgs) -> Result<Value, String>;
}
