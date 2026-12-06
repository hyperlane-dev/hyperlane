use super::*;

/// Applies a macro to a token stream.
///
/// This function takes a macro's metadata and a token stream, finds the corresponding
/// registered macro, and applies it.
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
///
/// # Panics
///
/// This function will panic if the macro is not found, if the macro format is unsupported,
/// or if a simple macro is given attributes.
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
    for injectable_macro in INJECTABLE_MACROS {
        if injectable_macro.name == macro_name {
            return match injectable_macro.handler {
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
    }
    Error::new_spanned(macro_meta, format!("Unsupported macro: {macro_name}")).to_compile_error()
}

/// Parses a `response_header(key => value)` meta entry when it uses `HeaderOperation::Set`.
///
/// # Arguments
///
/// - `&Meta` - The macro metadata entry to inspect.
///
/// # Returns
///
/// - `Option<(Expr, Expr)>` - `(key, value)` expressions when the entry is a set-header directive.
fn try_parse_set_response_header(meta: &Meta) -> Option<(Expr, Expr)> {
    let Meta::List(meta_list) = meta else {
        return None;
    };
    let ident: &Ident = meta_list.path.get_ident()?;
    if ident != INJECTABLE_MACRO_NAME_RESPONSE_HEADER {
        return None;
    }
    let header_data: ResponseHeaderData = parse2(meta_list.tokens.clone()).ok()?;
    if !matches!(header_data.operation, HeaderOperation::Set) {
        return None;
    }
    Some((header_data.key, header_data.value))
}

/// Applies a contiguous run of `response_header(key => value)` set directives in one batched call.
///
/// # Arguments
///
/// - `&[(Expr, Expr)]` - Contiguous `(key, value)` expressions in execution order.
/// - `proc_macro2::TokenStream` - The input token stream to inject into.
/// - `Position` - The position to inject the batched call.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The resulting token stream with one `set_headers_batch` statement.
fn apply_response_header_batch(
    pairs: &[(Expr, Expr)],
    item_stream: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    inject(position, item_stream, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_mut_context(false, context);
        let pair_tokens: Vec<proc_macro2::TokenStream> = pairs
            .iter()
            .map(|(key, value): &(Expr, Expr)| {
                quote! {
                    (
                        ::core::convert::AsRef::<str>::as_ref(&#key),
                        ::core::convert::AsRef::<str>::as_ref(&#value),
                    )
                }
            })
            .collect();
        quote! {
            #new_context.get_mut_response().set_headers_batch(&[#(#pair_tokens),*]);
        }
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
        if let Some(pair) = try_parse_set_response_header(meta_list[idx - 1]) {
            let mut batch: Vec<(Expr, Expr)> = vec![pair];
            let mut run_start: usize = idx - 1;
            while run_start > 0 {
                if let Some(prev_pair) = try_parse_set_response_header(meta_list[run_start - 1]) {
                    batch.push(prev_pair);
                    run_start -= 1;
                } else {
                    break;
                }
            }
            if batch.len() >= 2 {
                batch.reverse();
                current_stream =
                    apply_response_header_batch(&batch, current_stream, Position::Prologue);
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
        if let Some(pair) = try_parse_set_response_header(meta_list[idx]) {
            let mut batch: Vec<(Expr, Expr)> = vec![pair];
            let mut run_end: usize = idx + 1;
            while run_end < meta_list.len() {
                if let Some(next_pair) = try_parse_set_response_header(meta_list[run_end]) {
                    batch.push(next_pair);
                    run_end += 1;
                } else {
                    break;
                }
            }
            if batch.len() >= 2 {
                current_stream =
                    apply_response_header_batch(&batch, current_stream, Position::Epilogue);
                idx = run_end;
                continue;
            }
        }
        current_stream = apply_macro(meta_list[idx], current_stream, Position::Epilogue);
        idx += 1;
    }
    current_stream
}
