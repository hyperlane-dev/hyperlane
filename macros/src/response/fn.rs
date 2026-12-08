use super::*;

/// Sets response status code from macro input.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with status code setting.
pub(crate) fn response_status_code_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let value: Expr = match parse2(attr) {
        Ok(v) => v,
        Err(err) => return err.to_compile_error(),
    };
    let independent: bool = is_context_independent_expr(&value);
    inject_with_ctx_mut(
        position,
        item,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, independent);
            quote! {
                #receiver.set_status_code(#value as usize);
            }
        },
    )
}

/// Sets response reason phrase from macro input.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with reason phrase setting.
pub(crate) fn response_reason_phrase_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let value: Expr = match parse2(attr) {
        Ok(v) => v,
        Err(err) => return err.to_compile_error(),
    };
    let independent: bool = is_context_independent_expr(&value);
    inject_with_ctx_mut(
        position,
        item,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, independent);
            quote! {
                #receiver.set_reason_phrase(&#value);
            }
        },
    )
}

/// Sets or replaces response header from macro input.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with header operation.
pub(crate) fn response_header_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let header_data: ResponseHeaderData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    let key: Expr = header_data.key;
    let value: Expr = header_data.value;
    let operation: HeaderOperation = header_data.operation;
    let independent: bool =
        is_context_independent_expr(&key) && is_context_independent_expr(&value);
    inject_with_ctx_mut(
        position,
        item,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, independent);
            match operation {
                HeaderOperation::Add => {
                    quote! {
                        #receiver.add_header(&#key, &#value);
                    }
                }
                HeaderOperation::Set => {
                    quote! {
                        #receiver.set_header(&#key, &#value);
                    }
                }
            }
        },
    )
}

/// Sets response body from macro input.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with body setting.
pub(crate) fn response_body_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let body_data: ResponseBodyData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    let body: Expr = body_data.body;
    let independent: bool = is_context_independent_expr(&body);
    inject_with_ctx_mut(
        position,
        item,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, independent);
            quote! {
                #receiver.set_body(&#body);
            }
        },
    )
}

/// Clears all response headers from macro input.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with header operation.
pub(crate) fn clear_response_headers_macro(
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    inject_with_ctx_mut(
        position,
        item,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, true);
            quote! {
                #receiver.clear_headers();
            }
        },
    )
}

/// Sets response version from macro input.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with version setting.
pub(crate) fn response_version_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let value: Expr = match parse2(attr) {
        Ok(v) => v,
        Err(err) => return err.to_compile_error(),
    };
    let independent: bool = is_context_independent_expr(&value);
    inject_with_ctx_mut(
        position,
        item,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, independent);
            quote! {
                #receiver.set_version(#value);
            }
        },
    )
}
