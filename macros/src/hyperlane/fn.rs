use super::*;

/// Main macro for creating and configuring a Hyperlane server instance.
/// Supports both single and multiple variable-type pair initialization.
///
/// This macro expects an attribute in the format `#[hyperlane(variable_name: TypeName)]`
/// or `#[hyperlane(var1: Type1, var2: Type2, ...)]`.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream, containing the variable and type name.
/// - `proc_macro2::TokenStream` - The input token stream to process, typically an `async fn`.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with server initialization.
pub(crate) fn hyperlane_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let multi_hyperlane: MultiHyperlaneAttr = match parse2(attr) {
        Ok(attr) => attr,
        Err(err) => return err.to_compile_error(),
    };
    let input_fn: ItemFn = match parse2(item) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let vis: &Visibility = &input_fn.vis;
    let sig: &Signature = &input_fn.sig;
    let block: &Block = &input_fn.block;
    let attrs: &Vec<Attribute> = &input_fn.attrs;
    let stmts: &Vec<Stmt> = &block.stmts;
    let mut init_statements: Vec<proc_macro2::TokenStream> = Vec::new();
    for (var_name, type_name) in &multi_hyperlane.params {
        init_statements.push(quote! {
            let mut #var_name: #type_name = #type_name::default();
        });
        if type_name == SERVER_TYPE_KEY {
            init_statements.push(quote! {
                let mut hooks: Vec<::hyperlane::HookType> = ::hyperlane::inventory::iter().cloned().collect();
                ::hyperlane::HookType::assert_unique_order(hooks.clone());
                hooks.sort_by_key(|hook: &::hyperlane::HookType| hook.try_get_order());
                for hook in hooks {
                    #var_name.handle_hook(hook);
                }
            });
        }
    }
    quote! {
        #(#attrs)*
        #vis #sig {
            #(#init_statements)*
            #(#stmts)*
        }
    }
}
