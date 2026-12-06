use super::*;

/// Filters requests based on a boolean condition.
///
/// The function continues execution only if the provided code block returns `true`.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - A code block that returns a boolean value.
/// - `proc_macro2::TokenStream` - The function to which the attribute is applied.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The modified function wrapped with a conditional guard;
///   the original function body is executed only if the condition is `true`,
///   otherwise the function returns early without doing anything.
pub(crate) fn filter_macro(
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
            if !(#condition) {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}
