use super::*;

/// Expands macro with code inserted before method body, providing both context and stream identifiers.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `F` - Function to generate code inserted before, receiving context and stream idents.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with inserted code.
fn inject_at_start<F>(input: proc_macro2::TokenStream, before_fn: F) -> proc_macro2::TokenStream
where
    F: FnOnce(&Ident, &Ident) -> proc_macro2::TokenStream,
{
    let input_fn: ItemFn = match parse2(input) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let vis: &Visibility = &input_fn.vis;
    let sig: &Signature = &input_fn.sig;
    let block: &Block = &input_fn.block;
    let attrs: &Vec<Attribute> = &input_fn.attrs;
    match parse_context_from_signature(sig) {
        Ok(context) => match parse_stream_from_signature(sig) {
            Ok(stream) => {
                let before_code: proc_macro2::TokenStream = before_fn(&context, &stream);
                let stmts: &Vec<Stmt> = &block.stmts;
                quote! {
                    #(#attrs)*
                    #vis #sig {
                        #before_code
                        #(#stmts)*
                    }
                }
            }
            Err(err) => err.to_compile_error(),
        },
        Err(err) => err.to_compile_error(),
    }
}

/// Expands macro with code inserted after method body, providing both context and stream identifiers.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The input `TokenStream` to process.
/// - `F` - A closure that takes context and stream identifiers and returns a `TokenStream` to be inserted at the end of the method.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with inserted code.
fn inject_at_end<F>(input: proc_macro2::TokenStream, after_fn: F) -> proc_macro2::TokenStream
where
    F: FnOnce(&Ident, &Ident) -> proc_macro2::TokenStream,
{
    let input_fn: ItemFn = match parse2(input) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let vis: &Visibility = &input_fn.vis;
    let sig: &Signature = &input_fn.sig;
    let block: &Block = &input_fn.block;
    let attrs: &Vec<Attribute> = &input_fn.attrs;
    match parse_context_from_signature(sig) {
        Ok(context) => match parse_stream_from_signature(sig) {
            Ok(stream) => {
                let after_code: proc_macro2::TokenStream = after_fn(&context, &stream);
                let stmts: &Vec<Stmt> = &block.stmts;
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
                            #after_code
                        }
                    },
                    Some(expr) if tail_is_trivial => quote! {
                        #(#attrs)*
                        #vis #sig {
                            #(#normalized_leading)*
                            #after_code
                            #expr
                        }
                    },
                    Some(expr) => quote! {
                        #(#attrs)*
                        #vis #sig {
                            #(#normalized_leading)*
                            let __hyperlane_epilogue_result = { #expr };
                            #after_code
                            __hyperlane_epilogue_result
                        }
                    },
                    None => quote! {
                        #(#attrs)*
                        #vis #sig {
                            #(#normalized_leading)*
                            #after_code
                        }
                    },
                }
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
    match position {
        Position::Prologue => inject_at_start(input, hook),
        Position::Epilogue => inject_at_end(input, hook),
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
    for arg in sig.inputs.iter() {
        if let FnArg::Typed(pat_type) = arg
            && is_context_type(&pat_type.ty)
        {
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
            return Ok(ident);
        }
    }
    Err(Error::new_spanned(&sig.inputs, EXPECTED_CONTEXT_PARAMETER))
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
