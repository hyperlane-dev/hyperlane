use super::*;

/// Filters requests matching the specified host.
/// Supports both single and multiple host value checks.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with host filter.
pub(crate) fn host_macro(attr: TokenStream, item: TokenStream, position: Position) -> TokenStream {
    let multi_host: MultiHostData = parse_macro_input!(attr as MultiHostData);
    inject(position, item, |context: &Ident, _: &Ident| {
        if multi_host.host_values.is_empty() {
            quote! {}
        } else {
            let checks: Vec<proc_macro2::TokenStream> = multi_host
                .host_values
                .iter()
                .map(|host_value: &Expr| {
                    quote! {
                        __hyperlane_host.eq_ignore_ascii_case(::std::convert::AsRef::<str>::as_ref(&(#host_value)))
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
        }
    })
}

/// Rejects requests matching the specified host.
/// Supports both single and multiple host value checks.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with host rejection filter.
pub(crate) fn reject_host_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_host: MultiHostData = parse_macro_input!(attr as MultiHostData);
    inject(position, item, |context: &Ident, _: &Ident| {
        if multi_host.host_values.is_empty() {
            quote! {}
        } else {
            let checks: Vec<proc_macro2::TokenStream> = multi_host
                .host_values
                .iter()
                .map(|host_value: &Expr| {
                    quote! {
                        __hyperlane_host.eq_ignore_ascii_case(::std::convert::AsRef::<str>::as_ref(&(#host_value)))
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
        }
    })
}
