use super::*;

/// Rejects requests based on a boolean condition.
///
/// The function returns early if the provided code block returns `true`.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - A code block that returns a boolean value.
/// - `proc_macro2::TokenStream` - The function to which the attribute is applied.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The modified function wrapped with a conditional check;
///   if the condition evaluates to `true`, the function returns early,
///   otherwise the original function body is executed.
pub(crate) fn reject_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let condition: Expr = match parse2(attr) {
        Ok(expr) => expr,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |_: &Ident, _: &Ident| {
        quote! {
            if #condition {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}
