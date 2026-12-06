use super::*;

/// Internal implementation for the `route` attribute macro.
///
/// This function processes the route attribute and generates code to register
/// the decorated struct as a route handler in the inventory system.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream containing route parameters (path)
/// - `proc_macro2::TokenStream` - The struct token stream being decorated
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - A `TokenStream` containing the original struct and inventory registration code
///
/// # Generated Code
///
/// The macro generates:
/// - The original struct unchanged
/// - An `inventory::submit!` block that registers a `HookType` instance
/// - A handler factory that creates boxed handlers for the struct
pub(crate) fn route_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let route_attr: RouteAttr = match parse2(attr) {
        Ok(attr) => attr,
        Err(err) => return err.to_compile_error(),
    };
    let path: &Expr = &route_attr.path;
    let input_struct: ItemStruct = match parse2(item) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let struct_name: &Ident = &input_struct.ident;
    quote! {
        #input_struct
        impl #struct_name {
            #[doc(hidden)]
            pub const __HYPERLANE_ROUTE_PATH: &'static str = #path;
        }
        ::hyperlane::inventory::submit! {
            ::hyperlane::HookType::Route(#path, || ::hyperlane::Hook::factory::<#struct_name>())
        }
    }
}
