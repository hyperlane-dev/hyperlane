use super::*;

/// Registers a response middleware.
///
/// This macro takes a struct as input and registers it as a response middleware.
/// The registered struct will be used to create handlers that are called after the main request handler but before the response is sent.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute `TokenStream`, which can optionally specify an `order`.
/// - `proc_macro2::TokenStream` - The input token stream representing the struct to be registered as a middleware.
///
/// # Note
///
/// If an order parameter is not specified, the hook will have a higher priority than hooks with a specified order.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with the middleware registration.
pub(crate) fn response_middleware_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let attr_args: OrderAttr = match parse2(attr) {
        Ok(args) => args,
        Err(err) => return err.to_compile_error(),
    };
    let order: proc_macro2::TokenStream = expr_to_isize(&attr_args.order);
    let input_struct: ItemStruct = match parse2(item) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let struct_name: &Ident = &input_struct.ident;
    quote! {
        #input_struct
        ::hyperlane::inventory::submit! {
            ::hyperlane::HookType::ResponseMiddleware(#order, || ::hyperlane::Hook::factory::<#struct_name>())
        }
    }
}
