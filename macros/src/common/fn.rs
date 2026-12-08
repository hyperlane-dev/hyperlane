use super::*;

/// Splices injected statements into a parsed function at either prologue or epilogue position.
///
/// # Arguments
///
/// - `Position` - Where to splice `injected_code` (`Prologue` or `Epilogue`).
/// - `&ItemFn` - The parsed target function item.
/// - `proc_macro2::TokenStream` - Statements to inject.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The reconstructed function token stream.
pub(crate) fn splice_into_fn(
    position: Position,
    input_fn: &ItemFn,
    injected_code: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let vis: &Visibility = &input_fn.vis;
    let sig: &Signature = &input_fn.sig;
    let block: &Block = &input_fn.block;
    let attrs: &Vec<Attribute> = &input_fn.attrs;
    let stmts: &Vec<Stmt> = &block.stmts;
    match position {
        Position::Prologue => quote! {
            #(#attrs)*
            #vis #sig {
                #injected_code
                #(#stmts)*
            }
        },
        Position::Epilogue => {
            let (leading_stmts, tail_expr, tail_is_trivial): (
                &[Stmt],
                Option<proc_macro2::TokenStream>,
                bool,
            ) = if let Some((last, leading)) = stmts.split_last() {
                match last {
                    Stmt::Expr(expr, None) => {
                        let trivial: bool = matches!(expr, Expr::Lit(_))
                            || matches!(expr, Expr::Path(path) if path.path.segments.len() >= 2);
                        (leading, Some(quote! { #expr }), trivial)
                    }
                    _ => (stmts.as_slice(), None, false),
                }
            } else {
                (stmts.as_slice(), None, false)
            };
            let normalized_leading: Vec<proc_macro2::TokenStream> = leading_stmts
                .iter()
                .map(|stmt: &Stmt| match stmt {
                    Stmt::Expr(expr, None) => quote! { #expr; },
                    _ => quote! { #stmt },
                })
                .collect();
            match tail_expr {
                Some(expr) if matches!(sig.output, ReturnType::Default) => quote! {
                    #(#attrs)*
                    #vis #sig {
                        #(#normalized_leading)*
                        #expr;
                        #injected_code
                    }
                },
                Some(expr) if tail_is_trivial => quote! {
                    #(#attrs)*
                    #vis #sig {
                        #(#normalized_leading)*
                        #injected_code
                        #expr
                    }
                },
                Some(expr) => quote! {
                    #(#attrs)*
                    #vis #sig {
                        #(#normalized_leading)*
                        let __hyperlane_epilogue_result = { #expr };
                        #injected_code
                        __hyperlane_epilogue_result
                    }
                },
                None => quote! {
                    #(#attrs)*
                    #vis #sig {
                        #(#normalized_leading)*
                        #injected_code
                    }
                },
            }
        }
    }
}

/// Injects code into a method at a specified position, providing context ident, mutability, and stream ident.
///
/// # Arguments
///
/// - `Position` - The position at which to inject the code (`Prologue` or `Epilogue`).
/// - `proc_macro2::TokenStream` - The input `TokenStream` of the method to modify.
/// - `F` - A closure that receives `(&Ident, bool, &Ident)` and returns code to inject.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the modified `TokenStream` with the injected code.
pub(crate) fn inject_with_ctx_mut<F>(
    position: Position,
    input: proc_macro2::TokenStream,
    hook: F,
) -> proc_macro2::TokenStream
where
    F: FnOnce(&Ident, bool, &Ident) -> proc_macro2::TokenStream,
{
    let input_fn: ItemFn = match parse2(input) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let sig: &Signature = &input_fn.sig;
    match parse_context_info_from_signature(sig) {
        Ok((context, ctx_is_mut)) => match parse_stream_from_signature(sig) {
            Ok(stream) => {
                let injected_code: proc_macro2::TokenStream = hook(&context, ctx_is_mut, &stream);
                splice_into_fn(position, &input_fn, injected_code)
            }
            Err(err) => err.to_compile_error(),
        },
        Err(err) => err.to_compile_error(),
    }
}

/// Injects code into a method at a specified position, providing both context and stream identifiers.
///
/// # Arguments
///
/// - `Position` - The position at which to inject the code (`Prologue` or `Epilogue`).
/// - `proc_macro2::TokenStream` - The input `TokenStream` of the method to modify.
/// - `F` - A closure that generates the code to be injected, based on the method's context and stream identifiers.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the modified `TokenStream` with the injected code.
pub(crate) fn inject<F>(
    position: Position,
    input: proc_macro2::TokenStream,
    hook: F,
) -> proc_macro2::TokenStream
where
    F: FnOnce(&Ident, &Ident) -> proc_macro2::TokenStream,
{
    inject_with_ctx_mut(
        position,
        input,
        |context: &Ident, _: bool, stream: &Ident| hook(context, stream),
    )
}

/// Checks whether an expression is guaranteed not to borrow the handler's `Context` parameter.
///
/// # Arguments
///
/// - `&Expr` - Expression to inspect.
///
/// # Returns
///
/// - `bool` - `true` for literals, qualified paths, and references to context-independent expressions.
pub(crate) fn is_context_independent_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Path(path) => path.path.segments.len() >= 2,
        Expr::Reference(expr_ref) => is_context_independent_expr(&expr_ref.expr),
        _ => false,
    }
}

/// Emits a `&mut Response` receiver using direct `&mut Context` access when safe, avoiding `leak_mut`.
///
/// # Arguments
///
/// - `&Ident` - Context parameter identifier.
/// - `bool` - Whether the context parameter is `&mut Context`.
/// - `bool` - Whether all argument expressions are independent of `context`.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Token stream evaluating to `&mut Response`.
pub(crate) fn response_target_tokens(
    context: &Ident,
    ctx_is_mut: bool,
    is_independent: bool,
) -> proc_macro2::TokenStream {
    if ctx_is_mut && is_independent {
        quote! { #context.get_mut_response() }
    } else {
        let new_context: proc_macro2::TokenStream = leak_mut_context(false, context);
        quote! { #new_context.get_mut_response() }
    }
}

/// Emits a `&str` expression, passing string literals directly without an `AsRef::<str>::as_ref` wrapper.
///
/// # Arguments
///
/// - `&Expr` - String-like key or value expression.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Expression evaluating to `&str`.
pub(crate) fn str_ref_expr_tokens(expr: &Expr) -> proc_macro2::TokenStream {
    if let Expr::Lit(ExprLit {
        lit: Lit::Str(_), ..
    }) = expr
    {
        quote! { #expr }
    } else {
        quote! { ::core::convert::AsRef::<str>::as_ref(&(#expr)) }
    }
}

/// Checks if a type matches `::hyperlane::Context`.
///
/// This function checks if the given type is a reference to `::hyperlane::Context`.
///
/// # Arguments
///
/// - `&Type` - The type to check.
///
/// # Returns
///
/// - `bool` - Returns `true` if the type is `&::hyperlane::Context` or `&mut Context`, `false` otherwise.
fn is_context_type(ty: &Type) -> bool {
    if let Type::Reference(type_ref) = ty
        && let Type::Path(type_path) = &*type_ref.elem
    {
        let path: &Path = &type_path.path;
        let len: usize = path.segments.len();
        if len >= 2
            && path.segments[len - 2].ident == HYPERLANE_CRATE_NAME
            && path.segments[len - 1].ident == CONTEXT_TYPE_NAME
        {
            return true;
        }
        if len == 1 && path.segments[0].ident == CONTEXT_TYPE_NAME {
            return true;
        }
    }
    false
}

/// Checks if a type matches `::hyperlane::Stream`.
///
/// This function checks if the given type is a reference to `::hyperlane::Stream`.
///
/// # Arguments
///
/// - `&Type` - The type to check.
///
/// # Returns
///
/// - `bool` - Returns `true` if the type is `&::hyperlane::Stream` or `&mut Stream`, `false` otherwise.
fn is_stream_type(ty: &Type) -> bool {
    if let Type::Reference(type_ref) = ty
        && let Type::Path(type_path) = &*type_ref.elem
    {
        let path: &Path = &type_path.path;
        let len: usize = path.segments.len();
        if len >= 2
            && path.segments[len - 2].ident == HYPERLANE_CRATE_NAME
            && path.segments[len - 1].ident == STREAM_TYPE_NAME
        {
            return true;
        }
        if len == 1 && path.segments[0].ident == STREAM_TYPE_NAME {
            return true;
        }
    }
    false
}

/// Parses context identifier and reference mutability from function signature.
///
/// # Arguments
///
/// - `&Signature` - The function signature to parse.
///
/// # Returns
///
/// - `Result<(Ident, bool)>` - Returns `(context_ident, is_mut_ref)` or an error.
pub(crate) fn parse_context_info_from_signature(sig: &Signature) -> Result<(Ident, bool)> {
    for arg in sig.inputs.iter() {
        if let FnArg::Typed(pat_type) = arg
            && is_context_type(&pat_type.ty)
        {
            let is_mut: bool = is_mutable_reference_type(&pat_type.ty);
            let ident: Ident = match &*pat_type.pat {
                Pat::Ident(pat_ident) => pat_ident.ident.clone(),
                Pat::Wild(_) => Ident::new("_", Span::call_site()),
                _ => {
                    return Err(Error::new_spanned(
                        &pat_type.pat,
                        EXPECTED_IDENTIFIER_FOR_CONTEXT_PARAMETER,
                    ));
                }
            };
            return Ok((ident, is_mut));
        }
    }
    Err(Error::new_spanned(&sig.inputs, EXPECTED_CONTEXT_PARAMETER))
}

/// Parses context identifier from function signature by searching all parameters.
///
/// This function iterates through all function parameters and returns the first one
/// that has type `::hyperlane::Context`. It supports:
/// 1. Methods with self: Searches from the second parameter onwards
/// 2. Functions without self: Searches from the first parameter onwards
/// 3. Context parameter can be at any position
/// 4. Anonymous `_` parameters are returned as-is
///
/// # Arguments
///
/// - `&Signature` - The function signature to parse.
///
/// # Returns
///
/// - `Result<Ident>` - Returns the context identifier or an error.
pub(crate) fn parse_context_from_signature(sig: &Signature) -> Result<Ident> {
    parse_context_info_from_signature(sig).map(|(ident, _): (Ident, bool)| ident)
}

/// Parses stream identifier from function signature by searching all parameters.
///
/// This function iterates through all function parameters and returns the first one
/// that has type `::hyperlane::Stream`. It supports:
/// 1. Methods with self: Searches from the second parameter onwards
/// 2. Functions without self: Searches from the first parameter onwards
/// 3. Stream parameter can be at any position
/// 4. Anonymous `_` parameters are returned as-is
///
/// # Arguments
///
/// - `&Signature` - The function signature to parse.
///
/// # Returns
///
/// - `Result<Ident>` - Returns the stream identifier or an error.
pub(crate) fn parse_stream_from_signature(sig: &Signature) -> Result<Ident> {
    for arg in sig.inputs.iter() {
        if let FnArg::Typed(pat_type) = arg
            && is_stream_type(&pat_type.ty)
        {
            let ident: Ident = match &*pat_type.pat {
                Pat::Ident(pat_ident) => pat_ident.ident.clone(),
                Pat::Wild(_) => Ident::new("_", Span::call_site()),
                _ => {
                    return Err(Error::new_spanned(
                        &pat_type.pat,
                        EXPECTED_IDENTIFIER_FOR_STREAM_PARAMETER,
                    ));
                }
            };
            return Ok(ident);
        }
    }
    Err(Error::new_spanned(&sig.inputs, EXPECTED_STREAM_PARAMETER))
}

/// Convert an optional expression into an `Option<isize>` token stream.
///
/// This function supports integer and string literals only:
/// - Integer literals are parsed and converted into `Some(isize)`.
/// - String literals are parsed into `isize` and wrapped in `Some(...)`.
/// - Any other expression types will result in `None`.
/// - If `opt_expr` is `None`, the result is also `None`.
///
/// # Arguments
///
/// - `&Option<Expr>` - An optional reference to the expression to convert.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - A token stream representing `Some(isize)` for supported literals, or `None` otherwise.
pub(crate) fn expr_to_isize(opt_expr: &Option<Expr>) -> proc_macro2::TokenStream {
    match opt_expr {
        Some(expr) => match expr {
            Expr::Lit(ExprLit {
                lit: Lit::Int(lit_int),
                ..
            }) => match lit_int.base10_parse::<isize>() {
                Ok(value) => quote! { Some(#value) },
                Err(error) => error.to_compile_error(),
            },
            Expr::Unary(ExprUnary {
                op: UnOp::Neg(_),
                expr: inner,
                ..
            }) => match inner.as_ref() {
                Expr::Lit(ExprLit {
                    lit: Lit::Int(lit_int),
                    ..
                }) => {
                    let negated: String = format!("-{}", lit_int.base10_digits());
                    match negated.parse::<isize>() {
                        Ok(value) => quote! { Some(#value) },
                        Err(_) => {
                            Error::new_spanned(expr, CANNOT_PARSE_TO_ISIZE).to_compile_error()
                        }
                    }
                }
                _ => quote! { None },
            },
            Expr::Lit(ExprLit {
                lit: Lit::Str(lit_str),
                ..
            }) => match lit_str.value().parse::<isize>() {
                Ok(value) => quote! { Some(#value) },
                Err(_) => Error::new_spanned(lit_str, CANNOT_PARSE_TO_ISIZE).to_compile_error(),
            },
            _ => quote! { None },
        },
        None => quote! { None },
    }
}

/// Generates a token stream that calls `leak_mut()` method on the context identifier.
///
/// # Arguments
///
/// - `bool` - Whether to use `unsafe` or not.
/// - `&Ident` - The context variable identifier.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The token stream calling `#context.leak_mut()`.
///
/// # Safety
///
/// - The address is guaranteed to be a valid `Self` instance
///   that was previously converted from a reference and is managed by the runtime.
pub(crate) fn leak_mut_context(is_unsafe_error: bool, context: &Ident) -> proc_macro2::TokenStream {
    if is_unsafe_error {
        quote! {
          #context.leak_mut()
        }
    } else {
        quote! {
            unsafe { #context.leak_mut() }
        }
    }
}

/// Generates a token stream that calls `leak()` method on the context identifier.
///
/// # Arguments
///
/// - `bool` - Whether to use `unsafe` or not.
/// - `&Ident` - The context variable identifier.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The token stream calling `#context.leak()`.
///
/// # Safety
///
/// - The address is guaranteed to be a valid `Self` instance
///   that was previously converted from a reference and is managed by the runtime.
pub(crate) fn leak_context(is_unsafe_error: bool, context: &Ident) -> proc_macro2::TokenStream {
    if is_unsafe_error {
        quote! {
          #context.leak()
        }
    } else {
        quote! {
            unsafe { #context.leak() }
        }
    }
}
