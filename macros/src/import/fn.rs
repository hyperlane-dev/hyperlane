use super::*;

/// Injects an anonymous import at the top of the decorated function body.
///
/// This function parses the attribute as a path and prepends `use <path> as _;`
/// to the function body, bringing trait methods (or other importable items)
/// into scope without binding a name.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The path to import anonymously.
/// - `proc_macro2::TokenStream` - The function item to be modified.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Returns the expanded `TokenStream` with the anonymous import injected.
pub(crate) fn import_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let path: Path = match parse2(attr) {
        Ok(path) => path,
        Err(error) => return error.to_compile_error(),
    };
    let input_fn: ItemFn = match parse2(item) {
        Ok(item) => item,
        Err(error) => return error.to_compile_error(),
    };
    let attrs: &Vec<Attribute> = &input_fn.attrs;
    let vis: &Visibility = &input_fn.vis;
    let sig: &Signature = &input_fn.sig;
    let stmts: &Vec<Stmt> = &input_fn.block.stmts;
    quote! {
        #(#attrs)*
        #vis #sig {
            #[allow(unused_imports)]
            use #path as _;
            #(#stmts)*
        }
    }
}
