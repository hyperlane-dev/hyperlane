use super::*;

/// Applies a macro to a token stream.
///
/// This function takes a macro's metadata and a token stream, finds the corresponding
/// registered macro using binary search on the sorted table, and applies it.
///
/// # Arguments
///
/// - `&Meta` - The metadata of the macro to apply.
/// - `proc_macro2::TokenStream` - The token stream to apply the macro to.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The resulting token stream after applying the macro.
fn apply_macro(
    macro_meta: &Meta,
    item_stream: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let (macro_name, macro_attr): (String, proc_macro2::TokenStream) = match macro_meta {
        Meta::Path(path) => match path.get_ident() {
            Some(ident) => (ident.to_string(), proc_macro2::TokenStream::new()),
            None => {
                return Error::new_spanned(path, MACRO_PATH_SHOULD_HAVE_IDENTIFIER)
                    .to_compile_error();
            }
        },
        Meta::List(meta_list) => match meta_list.path.get_ident() {
            Some(ident) => (ident.to_string(), meta_list.tokens.clone()),
            None => {
                return Error::new_spanned(&meta_list.path, MACRO_PATH_SHOULD_HAVE_IDENTIFIER)
                    .to_compile_error();
            }
        },
        _ => {
            return Error::new_spanned(macro_meta, UNSUPPORTED_MACRO_FORMAT).to_compile_error();
        }
    };
    if let Ok(index) = INJECTABLE_MACROS
        .binary_search_by_key(&macro_name.as_str(), |entry: &InjectableMacro| entry.name)
    {
        return match INJECTABLE_MACROS[index].handler {
            Handler::WithAttr(handler) => handler(macro_attr, item_stream),
            Handler::NoAttrPosition(handler) => {
                if !macro_attr.is_empty() {
                    return Error::new_spanned(
                        macro_meta,
                        format!("Macro {macro_name} does not take attributes"),
                    )
                    .to_compile_error();
                }
                handler(item_stream, position)
            }
            Handler::WithAttrPosition(handler) => handler(macro_attr, item_stream, position),
        };
    }
    Error::new_spanned(macro_meta, format!("Unsupported macro: {macro_name}")).to_compile_error()
}

/// Checks whether a parsed [`ResponseOp`] references only context-independent expressions.
///
/// # Arguments
///
/// - `&ResponseOp` - The response operation to inspect.
///
/// # Returns
///
/// - `bool` - `true` when all sub-expressions are independent of `context`.
fn is_response_op_independent(op: &ResponseOp) -> bool {
    match op {
        ResponseOp::StatusCode(expr)
        | ResponseOp::ReasonPhrase(expr)
        | ResponseOp::Version(expr)
        | ResponseOp::Body(expr) => is_context_independent_expr(expr),
        ResponseOp::ClearHeaders => true,
        ResponseOp::HeaderSet(key, value) | ResponseOp::HeaderAdd(key, value) => {
            is_context_independent_expr(key) && is_context_independent_expr(value)
        }
    }
}

/// Attempts to parse a macro metadata entry as a fuseable response-mutating operation.
///
/// # Arguments
///
/// - `&Meta` - The macro metadata entry to inspect.
///
/// # Returns
///
/// - `Option<ResponseOp>` - Parsed response operation when valid and fuseable.
fn try_parse_response_op(meta: &Meta) -> Option<ResponseOp> {
    match meta {
        Meta::Path(path) => {
            let ident: &Ident = path.get_ident()?;
            if ident == INJECTABLE_MACRO_NAME_CLEAR_RESPONSE_HEADERS {
                Some(ResponseOp::ClearHeaders)
            } else {
                None
            }
        }
        Meta::List(meta_list) => {
            let ident: &Ident = meta_list.path.get_ident()?;
            let name: String = ident.to_string();
            match name.as_str() {
                INJECTABLE_MACRO_NAME_RESPONSE_STATUS_CODE => {
                    parse2::<Expr>(meta_list.tokens.clone())
                        .ok()
                        .map(ResponseOp::StatusCode)
                }
                INJECTABLE_MACRO_NAME_RESPONSE_REASON_PHRASE => {
                    parse2::<Expr>(meta_list.tokens.clone())
                        .ok()
                        .map(ResponseOp::ReasonPhrase)
                }
                INJECTABLE_MACRO_NAME_RESPONSE_VERSION => parse2::<Expr>(meta_list.tokens.clone())
                    .ok()
                    .map(ResponseOp::Version),
                INJECTABLE_MACRO_NAME_RESPONSE_BODY => {
                    parse2::<ResponseBodyData>(meta_list.tokens.clone())
                        .ok()
                        .map(|data: ResponseBodyData| ResponseOp::Body(data.body))
                }
                INJECTABLE_MACRO_NAME_RESPONSE_HEADER => {
                    let header_data: ResponseHeaderData = parse2(meta_list.tokens.clone()).ok()?;
                    match header_data.operation {
                        HeaderOperation::Set => {
                            Some(ResponseOp::HeaderSet(header_data.key, header_data.value))
                        }
                        HeaderOperation::Add => {
                            Some(ResponseOp::HeaderAdd(header_data.key, header_data.value))
                        }
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Attempts to parse a macro metadata entry as a fuseable cookie extractor.
///
/// # Arguments
///
/// - `&Meta` - The macro metadata entry to inspect.
///
/// # Returns
///
/// - `Option<(bool, Vec<(Expr, Ident)>)>` - `(unwrap_missing, params)` when valid.
fn try_parse_cookie_op(meta: &Meta) -> Option<(bool, Vec<(Expr, Ident)>)> {
    let Meta::List(meta_list) = meta else {
        return None;
    };
    let ident: &Ident = meta_list.path.get_ident()?;
    let unwrap_missing: bool = if ident == INJECTABLE_MACRO_NAME_TRY_GET_REQUEST_COOKIE {
        false
    } else if ident == INJECTABLE_MACRO_NAME_REQUEST_COOKIE {
        true
    } else {
        return None;
    };
    let data: MultiCookieData = parse2(meta_list.tokens.clone()).ok()?;
    Some((unwrap_missing, data.params))
}

/// Applies a contiguous sequence of response operations in one chained `&mut Response` expression.
///
/// # Arguments
///
/// - `&[ResponseOp]` - Contiguous response operations in execution order.
/// - `proc_macro2::TokenStream` - The input token stream to inject into.
/// - `Position` - The position to inject the fused response chain.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The resulting token stream with one chained response statement.
fn apply_response_op_chain(
    ops: &[ResponseOp],
    item_stream: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let all_independent: bool = ops.iter().all(is_response_op_independent);
    inject_with_ctx_mut(
        position,
        item_stream,
        |context: &Ident, ctx_is_mut: bool, _: &Ident| {
            let receiver: proc_macro2::TokenStream =
                response_target_tokens(context, ctx_is_mut, all_independent);
            let mut chain_calls: Vec<proc_macro2::TokenStream> = Vec::with_capacity(ops.len());
            let mut i: usize = 0;
            while i < ops.len() {
                if let ResponseOp::HeaderSet(first_k, first_v) = &ops[i] {
                    let mut pairs: Vec<(&Expr, &Expr)> = vec![(first_k, first_v)];
                    let mut end: usize = i + 1;
                    while end < ops.len() {
                        if let ResponseOp::HeaderSet(next_k, next_v) = &ops[end] {
                            pairs.push((next_k, next_v));
                            end += 1;
                        } else {
                            break;
                        }
                    }
                    if pairs.len() >= 2 {
                        let pair_tokens: Vec<proc_macro2::TokenStream> = pairs
                            .iter()
                            .map(|(k, v): &(&Expr, &Expr)| {
                                let k_ref: proc_macro2::TokenStream = str_ref_expr_tokens(k);
                                let v_ref: proc_macro2::TokenStream = str_ref_expr_tokens(v);
                                quote! { (#k_ref, #v_ref) }
                            })
                            .collect();
                        chain_calls.push(quote! {
                            .set_headers_batch(&[#(#pair_tokens),*])
                        });
                        i = end;
                        continue;
                    }
                }
                match &ops[i] {
                    ResponseOp::StatusCode(expr) => {
                        chain_calls.push(quote! { .set_status_code(#expr as usize) });
                    }
                    ResponseOp::ReasonPhrase(expr) => {
                        chain_calls.push(quote! { .set_reason_phrase(&#expr) });
                    }
                    ResponseOp::Version(expr) => {
                        chain_calls.push(quote! { .set_version(#expr) });
                    }
                    ResponseOp::ClearHeaders => {
                        chain_calls.push(quote! { .clear_headers() });
                    }
                    ResponseOp::HeaderSet(key, value) => {
                        chain_calls.push(quote! { .set_header(&#key, &#value) });
                    }
                    ResponseOp::HeaderAdd(key, value) => {
                        chain_calls.push(quote! { .add_header(&#key, &#value) });
                    }
                    ResponseOp::Body(expr) => {
                        chain_calls.push(quote! { .set_body(&#expr) });
                    }
                }
                i += 1;
            }
            quote! {
                #receiver #(#chain_calls)*;
            }
        },
    )
}

/// Applies fused consecutive cookie extractors in a single pass over the `Cookie` header.
///
/// # Arguments
///
/// - `&[(Expr, Ident)]` - Combined cookie `(key, variable)` pairs in execution order.
/// - `bool` - Whether missing cookies unwrap/default (`request_cookie`) or stay `Option` (`try_get_request_cookie`).
/// - `proc_macro2::TokenStream` - The input token stream to inject into.
/// - `Position` - The position to inject the fused cookie scan.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The resulting token stream with one single-pass cookie scan.
fn apply_cookie_batch(
    params: &[(Expr, Ident)],
    unwrap_missing: bool,
    item_stream: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    inject(position, item_stream, |context: &Ident, _: &Ident| {
        emit_cookie_extraction(context, params, unwrap_missing)
    })
}

/// Injects a list of macros before the decorated function.
///
/// The macros are applied in head-insertion order, meaning the first macro in the list
/// is the outermost macro.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The token stream representing the attributes of the macro.
/// - `proc_macro2::TokenStream` - The token stream representing the item to which the macro is applied.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The resulting token stream after applying all the prologue hooks.
pub(crate) fn prologue_macros_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let metas: Punctuated<Meta, Comma> =
        match Punctuated::<Meta, Token![,]>::parse_terminated.parse2(attr) {
            Ok(metas) => metas,
            Err(error) => return error.to_compile_error(),
        };
    let meta_list: Vec<&Meta> = metas.iter().collect();
    let mut current_stream: proc_macro2::TokenStream = item;
    let mut idx: usize = meta_list.len();
    while idx > 0 {
        if let Some(op) = try_parse_response_op(meta_list[idx - 1]) {
            let mut ops: Vec<ResponseOp> = vec![op];
            let mut run_start: usize = idx - 1;
            while run_start > 0 {
                if let Some(prev_op) = try_parse_response_op(meta_list[run_start - 1]) {
                    ops.push(prev_op);
                    run_start -= 1;
                } else {
                    break;
                }
            }
            if ops.len() >= 2 {
                ops.reverse();
                current_stream = apply_response_op_chain(&ops, current_stream, Position::Prologue);
                idx = run_start;
                continue;
            }
        }
        if let Some((unwrap_missing, mut params)) = try_parse_cookie_op(meta_list[idx - 1]) {
            let mut groups: Vec<Vec<(Expr, Ident)>> = vec![params];
            let mut run_start: usize = idx - 1;
            while run_start > 0 {
                if let Some((prev_unwrap, prev_params)) =
                    try_parse_cookie_op(meta_list[run_start - 1])
                    && prev_unwrap == unwrap_missing
                {
                    groups.push(prev_params);
                    run_start -= 1;
                } else {
                    break;
                }
            }
            if groups.len() >= 2 {
                groups.reverse();
                params = groups.into_iter().flatten().collect();
                current_stream =
                    apply_cookie_batch(&params, unwrap_missing, current_stream, Position::Prologue);
                idx = run_start;
                continue;
            }
        }
        idx -= 1;
        current_stream = apply_macro(meta_list[idx], current_stream, Position::Prologue);
    }
    current_stream
}

/// Injects a list of macros after the decorated function.
///
/// The macros are applied in tail-insertion order, meaning the last macro in the list
/// is the outermost macro.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The token stream representing the attributes of the macro.
/// - `proc_macro2::TokenStream` - The token stream representing the item to which the macro is applied.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The resulting token stream after applying all the epilogue hooks.
pub(crate) fn epilogue_macros_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let metas: Punctuated<Meta, Comma> =
        match Punctuated::<Meta, Token![,]>::parse_terminated.parse2(attr) {
            Ok(metas) => metas,
            Err(error) => return error.to_compile_error(),
        };
    let meta_list: Vec<&Meta> = metas.iter().collect();
    let mut current_stream: proc_macro2::TokenStream = item;
    let mut idx: usize = 0;
    while idx < meta_list.len() {
        if let Some(op) = try_parse_response_op(meta_list[idx]) {
            let mut ops: Vec<ResponseOp> = vec![op];
            let mut run_end: usize = idx + 1;
            while run_end < meta_list.len() {
                if let Some(next_op) = try_parse_response_op(meta_list[run_end]) {
                    ops.push(next_op);
                    run_end += 1;
                } else {
                    break;
                }
            }
            if ops.len() >= 2 {
                current_stream = apply_response_op_chain(&ops, current_stream, Position::Epilogue);
                idx = run_end;
                continue;
            }
        }
        if let Some((unwrap_missing, mut params)) = try_parse_cookie_op(meta_list[idx]) {
            let mut run_end: usize = idx + 1;
            while run_end < meta_list.len() {
                if let Some((next_unwrap, next_params)) = try_parse_cookie_op(meta_list[run_end])
                    && next_unwrap == unwrap_missing
                {
                    params.extend(next_params);
                    run_end += 1;
                } else {
                    break;
                }
            }
            if run_end > idx + 1 {
                current_stream =
                    apply_cookie_batch(&params, unwrap_missing, current_stream, Position::Epilogue);
                idx = run_end;
                continue;
            }
        }
        current_stream = apply_macro(meta_list[idx], current_stream, Position::Epilogue);
        idx += 1;
    }
    current_stream
}
