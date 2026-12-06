use super::*;

/// Registers a panic hook.
///
/// This macro takes a struct as input and registers it as a panic hook.
/// The registered struct will be used to create handlers when a panic occurs within the application.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute `TokenStream`, which can optionally specify an `order`.
/// - `proc_macro2::TokenStream` - The input `TokenStream` representing the struct to be registered as a hook.
///
/// # Note
///
/// If an order parameter is not specified, the hook will have a higher priority than hooks with a specified order.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the expanded `TokenStream` with the hook registration.
pub(crate) fn task_panic_macro(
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
            ::hyperlane::HookType::TaskPanic(#order, || ::hyperlane::Hook::factory::<#struct_name>())
        }
    }
}

/// Registers a request error hook.
///
/// This macro takes a struct as input and registers it as a request error hook.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute `TokenStream`, which can optionally specify an `order`.
/// - `proc_macro2::TokenStream` - The input `TokenStream` representing the struct to be registered as a hook.
///
/// # Note
///
/// If an order parameter is not specified, the hook will have a higher priority than hooks with a specified order.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the expanded `TokenStream` with the hook registration.
pub(crate) fn request_error_macro(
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
            ::hyperlane::HookType::RequestError(#order, || ::hyperlane::Hook::factory::<#struct_name>())
        }
    }
}

/// Expands macro to add multiple pre-hook function calls.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream containing a list of function names or expressions.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the expanded `TokenStream` with multiple pre-hook calls.
pub(crate) fn prologue_hooks_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let functions: Punctuated<Expr, Token![,]> =
        match Punctuated::<Expr, Token![,]>::parse_terminated.parse2(attr) {
            Ok(functions) => functions,
            Err(err) => return err.to_compile_error(),
        };
    inject(position, item, |context: &Ident, stream: &Ident| {
        let hook_calls: Vec<proc_macro2::TokenStream> = functions
            .iter()
            .map(|function_expr: &Expr| {
                quote! {
                    let _ = #function_expr(#stream, #context).await;
                }
            })
            .collect();
        quote! {
            #(#hook_calls)*
        }
    })
}

/// Expands macro to add multiple post-hook function calls.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream containing a list of function names or expressions.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the expanded `TokenStream` with multiple post-hook calls.
pub(crate) fn epilogue_hooks_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let functions: Punctuated<Expr, Token![,]> =
        match Punctuated::<Expr, Token![,]>::parse_terminated.parse2(attr) {
            Ok(functions) => functions,
            Err(err) => return err.to_compile_error(),
        };
    inject(position, item, |context: &Ident, stream: &Ident| {
        let hook_calls: Vec<proc_macro2::TokenStream> = functions
            .iter()
            .map(|function_expr: &Expr| {
                quote! {
                    let _ = #function_expr(#stream, #context).await;
                }
            })
            .collect();
        quote! {
            #(#hook_calls)*
        }
    })
}
