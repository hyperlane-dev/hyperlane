use super::*;

/// Filters requests matching the specified host.
/// Supports both single and multiple host value checks.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with host filter.
pub(crate) fn host_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_host: MultiHostData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let checks: Vec<proc_macro2::TokenStream> = multi_host
            .host_values
            .iter()
            .map(|host_value: &Expr| {
                let value_ref: proc_macro2::TokenStream = str_ref_expr_tokens(host_value);
                quote! {
                    __hyperlane_host.eq_ignore_ascii_case(#value_ref)
                }
            })
            .collect();
        quote! {
            if {
                let __hyperlane_host: &str = #context.get_request().get_host();
                !(#(#checks)||*)
            } {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}

/// Rejects requests matching the specified host.
/// Supports both single and multiple host value checks.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with host rejection filter.
pub(crate) fn reject_host_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_host: MultiHostData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let checks: Vec<proc_macro2::TokenStream> = multi_host
            .host_values
            .iter()
            .map(|host_value: &Expr| {
                let value_ref: proc_macro2::TokenStream = str_ref_expr_tokens(host_value);
                quote! {
                    __hyperlane_host.eq_ignore_ascii_case(#value_ref)
                }
            })
            .collect();
        quote! {
            if {
                let __hyperlane_host: &str = #context.get_request().get_host();
                #(#checks)||*
            } {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}
