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

/// Monomorphized AST builder separating direct document parsing from cached template construction.
pub(crate) trait GraphqlAstBuilder {
    /// Value node produced for a GraphQL argument expression.
    type ArgVal;
    /// Accumulator for list literal elements.
    type ArrayAcc;
    /// Accumulator for input object literal entries.
    type ObjectAcc;
    /// Accumulator for field call arguments.
    type ArgsAcc;
    /// Field selection node type.
    type Field;
    /// Final operation AST type.
    type Operation;

    /// Resolves or records a `$variable` reference by name.
    ///
    /// # Arguments
    ///
    /// - `&str` - Variable identifier without leading `$`.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Resolved JSON value or variable placeholder.
    fn resolve_var(&self, name: &str) -> Self::ArgVal;

    /// Wraps a static JSON literal value.
    ///
    /// # Arguments
    ///
    /// - `Value` - Parsed static JSON literal.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Builder value node.
    fn make_static(&self, val: Value) -> Self::ArgVal;

    /// Starts accumulating a GraphQL list literal.
    ///
    /// # Returns
    ///
    /// - `Self::ArrayAcc` - Empty list accumulator.
    fn new_array(&self) -> Self::ArrayAcc;

    /// Appends one parsed element to a list accumulator.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ArrayAcc` - List accumulator.
    /// - `Self::ArgVal` - Parsed element value.
    fn push_array(&self, acc: &mut Self::ArrayAcc, elem: Self::ArgVal);

    /// Finalizes a list accumulator into a value node.
    ///
    /// # Arguments
    ///
    /// - `Self::ArrayAcc` - Completed list accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Finalized list value node.
    fn finish_array(&self, acc: Self::ArrayAcc) -> Self::ArgVal;

    /// Starts accumulating a GraphQL input object literal.
    ///
    /// # Returns
    ///
    /// - `Self::ObjectAcc` - Empty object accumulator.
    fn new_object(&self) -> Self::ObjectAcc;

    /// Inserts one parsed key-value pair into an input object accumulator.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ObjectAcc` - Input object accumulator.
    /// - `String` - Field key.
    /// - `Self::ArgVal` - Parsed field value.
    fn insert_object(&self, acc: &mut Self::ObjectAcc, key: String, val: Self::ArgVal);

    /// Finalizes an input object accumulator into a value node.
    ///
    /// # Arguments
    ///
    /// - `Self::ObjectAcc` - Completed object accumulator.
    ///
    /// # Returns
    ///
    /// - `Self::ArgVal` - Finalized object value node.
    fn finish_object(&self, acc: Self::ObjectAcc) -> Self::ArgVal;

    /// Starts accumulating arguments for one field selection.
    ///
    /// # Returns
    ///
    /// - `Self::ArgsAcc` - Empty field argument accumulator.
    fn new_args(&self) -> Self::ArgsAcc;

    /// Inserts one parsed field argument into the accumulator.
    ///
    /// # Arguments
    ///
    /// - `&mut Self::ArgsAcc` - Field argument accumulator.
    /// - `String` - Argument name.
    /// - `Self::ArgVal` - Parsed argument value.
    fn insert_arg(&self, acc: &mut Self::ArgsAcc, key: String, val: Self::ArgVal);

    /// Records whether `name` duplicates an earlier sibling field name when needed.
    ///
    /// # Arguments
    ///
    /// - `&[Self::Field]` - Previously parsed sibling fields.
    /// - `&str` - Current field name.
    /// - `&mut bool` - Running duplicate-name flag.
    fn check_duplicate_name(&self, fields: &[Self::Field], name: &str, has_dup: &mut bool);

    /// Constructs one finalized field selection node.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional response alias.
    /// - `String` - Canonical field name.
    /// - `Self::ArgsAcc` - Accumulated field arguments.
    /// - `Vec<Self::Field>` - Parsed nested sub-field selections.
    /// - `bool` - Whether nested sub-fields contain duplicate names.
    ///
    /// # Returns
    ///
    /// - `Self::Field` - Finalized field node.
    fn build_field(
        &self,
        alias: Option<String>,
        name: String,
        args: Self::ArgsAcc,
        sub_fields: Vec<Self::Field>,
        has_duplicate_sub_names: bool,
    ) -> Self::Field;

    /// Constructs the finalized operation AST node.
    ///
    /// # Arguments
    ///
    /// - `OperationKind` - Parsed operation kind.
    /// - `Option<String>` - Optional operation name.
    /// - `Vec<Self::Field>` - Root field selections.
    ///
    /// # Returns
    ///
    /// - `Self::Operation` - Finalized operation node.
    fn build_operation(
        &self,
        kind: OperationKind,
        name: Option<String>,
        selections: Vec<Self::Field>,
    ) -> Self::Operation;
}
