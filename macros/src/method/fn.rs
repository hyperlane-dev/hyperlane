use super::*;

/// Creates a method check function for HTTP request validation.
///
/// # Arguments
///
/// - `&Ident` - The HTTP method name as an ident.
///
/// # Returns
///
/// Returns a closure that generates the method check code.
pub(crate) fn create_method_check(
    method: &Ident,
) -> impl FnOnce(&Ident, &Ident) -> proc_macro2::TokenStream {
    let method_str: String = method.to_string();
    move |context: &Ident, _: &Ident| {
        let check_fn: Ident = Ident::new(&format!("is_{method_str}"), context.span());
        quote! {
            if !#context.get_request().get_method().#check_fn() {
                return ::hyperlane::Status::Continue;
            }
        }
    }
}

/// Handles HTTP requests for multiple method types.
///
/// This macro allows a handler to respond to multiple HTTP methods.
/// It generates code that checks if the request method matches any of the specified methods.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute `TokenStream` containing the list of allowed HTTP methods.
/// - `proc_macro2::TokenStream` - The input `TokenStream` representing the handler function.
/// - `Position` - The position at which to inject the method check code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the expanded `TokenStream` with the methods check code injected.
pub(crate) fn methods_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let methods: RequestMethods = match parse2(attr) {
        Ok(methods) => methods,
        Err(err) => return err.to_compile_error(),
    };
    if methods.methods.len() == 1 {
        let only_method: &Ident = &methods.methods[0];
        let method_str: String = only_method.to_string();
        let check_fn: Ident = Ident::new(&format!("is_{method_str}"), only_method.span());
        return inject(position, item, |context: &Ident, _: &Ident| {
            quote! {
                if !#context.get_request().get_method().#check_fn() {
                    return ::hyperlane::Status::Continue;
                }
            }
        });
    }
    let method_checks: Vec<proc_macro2::TokenStream> = methods
        .methods
        .iter()
        .map(|method: &Ident| {
            let method_str: String = method.to_string();
            let check_fn: Ident = Ident::new(&format!("is_{method_str}"), method.span());
            quote! {
                __hyperlane_method.#check_fn()
            }
        })
        .collect();
    inject(position, item, |context: &Ident, _: &Ident| {
        quote! {
            if {
                let __hyperlane_method: &::hyperlane::Method = #context.get_request().get_method();
                !(#(#method_checks)||*)
            } {
                return ::hyperlane::Status::Continue;
            }
        }
    })
}

/// Implements an HTTP method macro.
///
/// This macro generates a handler function for a specific HTTP method (e.g., GET, POST).
/// It expands to a check that aborts the request if the HTTP method does not match.
///
/// # Arguments
///
/// - `$name` - The name of the generated handler function.
/// - `$submit_name` - The string name for macro registration as an ident.
/// - `$method` - The HTTP method as an ident (e.g., get, post).
///
/// # Returns
///
/// Returns a macro that generates a handler function for the specified HTTP method.
macro_rules! impl_http_method_macro {
    ($name:ident, $submit_name:ident, $method:ident) => {
        pub(crate) fn $name(
            item: proc_macro2::TokenStream,
            position: Position,
        ) -> proc_macro2::TokenStream {
            inject(
                position,
                item,
                create_method_check(&Ident::new(stringify!($method), Span::call_site())),
            )
        }
    };
}

impl_http_method_macro!(is_get_method_handler, is_get_method, get);
impl_http_method_macro!(is_post_method_handler, is_post_method, post);
impl_http_method_macro!(is_put_method_handler, is_put_method, put);
impl_http_method_macro!(is_delete_method_handler, is_delete_method, delete);
impl_http_method_macro!(is_patch_method_handler, is_patch_method, patch);
impl_http_method_macro!(is_head_method_handler, is_head_method, head);
impl_http_method_macro!(is_options_method_handler, is_options_method, options);
impl_http_method_macro!(is_connect_method_handler, is_connect_method, connect);
impl_http_method_macro!(is_trace_method_handler, is_trace_method, trace);
impl_http_method_macro!(is_unknown_method_handler, is_unknown_method, unknown);
