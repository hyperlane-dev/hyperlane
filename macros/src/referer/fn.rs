use super::*;

/// Filters requests matching the specified Referer header.
/// Supports both single and multiple referer value checks.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with Referer filter.
pub(crate) fn referer_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_referer: MultiRefererData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let checks: Vec<proc_macro2::TokenStream> = multi_referer
            .referer_values
            .iter()
            .map(|referer_value: &Expr| {
                quote! {
                    referer_header.as_str() == ::std::convert::AsRef::<str>::as_ref(&(#referer_value))
                }
            })
            .collect();
        quote! {
            if #context
                .get_request()
                .get_headers()
                .get(::hyperlane::REFERER)
                .and_then(|values: &::std::collections::VecDeque<::std::string::String>| values.back())
                .map_or(true, |referer_header: &::std::string::String| {
                    !(#(#checks)||*)
                })
            {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}

/// Rejects requests matching the specified Referer header.
/// Supports both single and multiple referer value checks.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with Referer rejection filter.
pub(crate) fn reject_referer_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_referer: MultiRefererData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let checks: Vec<proc_macro2::TokenStream> = multi_referer
            .referer_values
            .iter()
            .map(|referer_value: &Expr| {
                quote! {
                    referer_header.as_str() == ::std::convert::AsRef::<str>::as_ref(&(#referer_value))
                }
            })
            .collect();
        quote! {
            if #context
                .get_request()
                .get_headers()
                .get(::hyperlane::REFERER)
                .and_then(|values: &::std::collections::VecDeque<::std::string::String>| values.back())
                .map_or(false, |referer_header: &::std::string::String| {
                    #(#checks)||*
                })
            {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}
