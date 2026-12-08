use super::*;

/// Gets raw request body and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with body extraction.
pub(crate) fn request_body_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_body: MultiRequestBodyData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_body.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_body.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::std::vec::Vec<u8> = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::std::vec::Vec<u8> = #new_context.get_request().get_body();
            #(#rest)*
        }
    })
}

/// Parses request body as JSON and assigns to specified variable.
/// Supports both single and multiple variable-type pair extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with JSON parsing.
pub(crate) fn request_body_json_result_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_body_json: MultiRequestBodyJsonData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_body_json.params.iter().map(|(variable, type_name): &(Ident, Type)| {
            quote! {
                let #variable: Result<#type_name, ::hyperlane::serde_json::Error> = #context.get_request().try_get_body_json::<#type_name>();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Parses request body as JSON and assigns to specified variable.
/// Supports both single and multiple variable-type pair extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with JSON parsing.
pub(crate) fn request_body_json_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_body_json: MultiRequestBodyJsonData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_body_json.params.iter().map(|(variable, type_name): &(Ident, Type)| {
            quote! {
                let #variable: #type_name = #context.get_request().get_body_json::<#type_name>();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Preformats a plain ASCII compile-time attribute key literal into `"External(\"<key>\")"`.
///
/// # Arguments
///
/// - `&Expr` - Candidate key expression.
///
/// # Returns
///
/// - `Option<String>` - Preformatted map key when safe for direct lookup.
fn try_preformat_external_attr_key(key_expr: &Expr) -> Option<String> {
    let Expr::Lit(expr_lit) = key_expr else {
        return None;
    };
    let Lit::Str(lit_str) = &expr_lit.lit else {
        return None;
    };
    let raw: String = lit_str.value();
    if raw.starts_with("__") {
        return None;
    }
    if !raw
        .bytes()
        .all(|b: u8| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    {
        return None;
    }
    Some(format!("External(\"{raw}\")"))
}

/// Lowers string literal header keys at compile time and reports whether the key is already lowercase.
///
/// # Arguments
///
/// - `&Expr` - The header key expression.
///
/// # Returns
///
/// - `(proc_macro2::TokenStream, bool)` - Lowercased tokens and `true` when guaranteed lowercase.
fn lower_header_key_tokens(key_expr: &Expr) -> (proc_macro2::TokenStream, bool) {
    if let Expr::Lit(expr_lit) = key_expr
        && let Lit::Str(lit_str) = &expr_lit.lit
    {
        let lowered: String = lit_str.value().to_ascii_lowercase();
        return (quote! { #lowered }, true);
    }
    (quote! { #key_expr }, false)
}

/// Gets request attribute by key and assigns to specified variable.
/// Supports both single and multiple attribute extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with attribute extraction.
pub(crate) fn try_get_attribute_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_attr: MultiAttributeData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let preformatted_keys: Vec<Option<String>> = multi_attr
            .params
            .iter()
            .map(|(key_name, _, _): &(Expr, Ident, Type)| try_preformat_external_attr_key(key_name))
            .collect();
        let all_preformatted: bool = preformatted_keys
            .iter()
            .all(|key_opt: &Option<String>| key_opt.is_some());
        if all_preformatted && multi_attr.params.len() >= 2 {
            let tys: Vec<proc_macro2::TokenStream> = multi_attr
                .params
                .iter()
                .map(|(_, _, type_name): &(Expr, Ident, Type)| quote! { Option<#type_name> })
                .collect();
            let nones: Vec<proc_macro2::TokenStream> = multi_attr
                .params
                .iter()
                .map(|_: &(Expr, Ident, Type)| quote! { ::core::option::Option::None })
                .collect();
            let lookups: Vec<proc_macro2::TokenStream> = multi_attr
                .params
                .iter()
                .zip(preformatted_keys.iter())
                .map(
                    |((_, _, type_name), preformatted_opt): (
                        &(Expr, Ident, Type),
                        &Option<String>,
                    )| {
                        let preformatted: &str = preformatted_opt.as_deref().unwrap_or_default();
                        quote! {
                            __hyperlane_attrs
                                .get(#preformatted)
                                .and_then(|__hyperlane_attr: &::hyperlane::ArcAnySendSync| {
                                    __hyperlane_attr.downcast_ref::<#type_name>()
                                })
                                .cloned()
                        }
                    },
                )
                .collect();
            let bindings: Vec<proc_macro2::TokenStream> = multi_attr
                .params
                .iter()
                .enumerate()
                .map(
                    |(idx, (_, variable, type_name)): (usize, &(Expr, Ident, Type))| {
                        let index: Index = Index::from(idx);
                        quote! {
                            let #variable: Option<#type_name> = __hyperlane_attr_tuple.#index;
                        }
                    },
                )
                .collect();
            return quote! {
                let __hyperlane_attr_tuple: (#(#tys),*) = {
                    let __hyperlane_attrs: &::hyperlane::ThreadSafeAttributeStore = #context.get_attributes();
                    if __hyperlane_attrs.is_empty() {
                        (#(#nones),*)
                    } else {
                        (#(#lookups),*)
                    }
                };
                #(#bindings)*
            };
        }
        let has_preformatted: bool = preformatted_keys
            .iter()
            .any(|key_opt: &Option<String>| key_opt.is_some());
        let bind_map: proc_macro2::TokenStream = if has_preformatted {
            quote! {
                let __hyperlane_attrs: &::hyperlane::ThreadSafeAttributeStore = #context.get_attributes();
            }
        } else {
            quote! {}
        };
        let statements: Vec<proc_macro2::TokenStream> = multi_attr
            .params
            .iter()
            .zip(preformatted_keys.iter())
            .map(
                |((key_name, variable, type_name), preformatted_opt): (
                    &(Expr, Ident, Type),
                    &Option<String>,
                )| {
                    if let Some(preformatted) = preformatted_opt {
                        quote! {
                            let #variable: Option<#type_name> = __hyperlane_attrs
                                .get(#preformatted)
                                .and_then(|__hyperlane_attr: &::hyperlane::ArcAnySendSync| {
                                    __hyperlane_attr.downcast_ref::<#type_name>()
                                })
                                .cloned();
                        }
                    } else {
                        quote! {
                            let #variable: Option<#type_name> = #context.try_get_attribute(&#key_name);
                        }
                    }
                },
            )
            .collect();
        quote! {
            #bind_map
            #(#statements)*
        }
    })
}

/// Gets request attribute by key and assigns to specified variable.
/// Supports both single and multiple attribute extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with attribute extraction.
pub(crate) fn attribute_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_attr: MultiAttributeData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let preformatted_keys: Vec<Option<String>> = multi_attr
            .params
            .iter()
            .map(|(key_name, _, _): &(Expr, Ident, Type)| try_preformat_external_attr_key(key_name))
            .collect();
        let has_preformatted: bool = preformatted_keys
            .iter()
            .any(|key_opt: &Option<String>| key_opt.is_some());
        let bind_map: proc_macro2::TokenStream = if has_preformatted {
            quote! {
                let __hyperlane_attrs: &::hyperlane::ThreadSafeAttributeStore = #context.get_attributes();
            }
        } else {
            quote! {}
        };
        let statements: Vec<proc_macro2::TokenStream> = multi_attr
            .params
            .iter()
            .zip(preformatted_keys.iter())
            .map(
                |((key_name, variable, type_name), preformatted_opt): (
                    &(Expr, Ident, Type),
                    &Option<String>,
                )| {
                    if let Some(preformatted) = preformatted_opt {
                        quote! {
                            let #variable: #type_name = match __hyperlane_attrs
                                .get(#preformatted)
                                .and_then(|__hyperlane_attr: &::hyperlane::ArcAnySendSync| {
                                    __hyperlane_attr.downcast_ref::<#type_name>()
                                })
                                .cloned()
                            {
                                ::core::option::Option::Some(__hyperlane_val) => __hyperlane_val,
                                ::core::option::Option::None => #context.get_attribute(&#key_name),
                            };
                        }
                    } else {
                        quote! {
                            let #variable: #type_name = #context.get_attribute(&#key_name);
                        }
                    }
                },
            )
            .collect();
        quote! {
            #bind_map
            #(#statements)*
        }
    })
}

/// Gets all request attributes and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with attributes extraction.
pub(crate) fn attributes_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_attrs: MultiAttributesData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_attrs.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_attrs.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::hyperlane::ThreadSafeAttributeStore = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::hyperlane::ThreadSafeAttributeStore = #new_context.get_attributes();
            #(#rest)*
        }
    })
}

/// Gets panic data and assigns to specified variable wrapped in Option.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with panic data extraction.
pub(crate) fn try_get_task_panic_data_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_task_panic_data: MultiPanicData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_task_panic_data.variables.iter().map(|variable: &Ident| {
            quote! {
                let #variable: Option<::hyperlane::PanicData> = #context.try_get_task_panic_data();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets panic data and assigns to specified variable with panic on missing value.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with panic data extraction.
pub(crate) fn task_panic_data_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_task_panic_data: MultiPanicData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_task_panic_data
            .variables
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: ::hyperlane::PanicData = #context.get_task_panic_data();
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request error data and assigns to specified variable wrapped in Option.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with request error data extraction.
pub(crate) fn try_get_request_error_data_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_error_data: MultiRequestErrorData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_error_data.variables.iter().map(|variable: &Ident| {
            quote! {
                let #variable: Option<::hyperlane::RequestError> = #context.try_get_request_error_data();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request error data and assigns to specified variable with panic on missing value.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with request error data extraction.
pub(crate) fn request_error_data_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_error_data: MultiRequestErrorData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_error_data
            .variables
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: ::hyperlane::RequestError = #context.get_request_error_data();
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets route parameter by key and assigns to specified variable.
/// Supports both single and multiple route parameter extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with route param extraction.
pub(crate) fn try_get_route_param_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_param: MultiRouteParamData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        if multi_param.params.len() >= 2 {
            let tys: Vec<proc_macro2::TokenStream> = multi_param
                .params
                .iter()
                .map(|_: &(Expr, Ident)| quote! { Option<String> })
                .collect();
            let nones: Vec<proc_macro2::TokenStream> = multi_param
                .params
                .iter()
                .map(|_: &(Expr, Ident)| quote! { ::core::option::Option::None })
                .collect();
            let lookups: Vec<proc_macro2::TokenStream> = multi_param
                .params
                .iter()
                .map(|(key_name, _): &(Expr, Ident)| {
                    let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
                    quote! { __hyperlane_route_params.get(#key_ref).cloned() }
                })
                .collect();
            let bindings: Vec<proc_macro2::TokenStream> = multi_param
                .params
                .iter()
                .enumerate()
                .map(|(idx, (_, variable)): (usize, &(Expr, Ident))| {
                    let index: Index = Index::from(idx);
                    quote! {
                        let #variable: Option<String> = __hyperlane_param_tuple.#index;
                    }
                })
                .collect();
            return quote! {
                let __hyperlane_param_tuple: (#(#tys),*) = {
                    let __hyperlane_route_params: &::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #context.get_route_params();
                    if __hyperlane_route_params.is_empty() {
                        (#(#nones),*)
                    } else {
                        (#(#lookups),*)
                    }
                };
                #(#bindings)*
            };
        }
        let (key_name, variable): &(Expr, Ident) = &multi_param.params[0];
        let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
        quote! {
            let #variable: Option<String> = #context.get_route_params().get(#key_ref).cloned();
        }
    })
}

/// Gets route parameter by key and assigns to specified variable.
/// Supports both single and multiple route parameter extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with route param extraction.
pub(crate) fn route_param_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_param: MultiRouteParamData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_param
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
                quote! {
                    let #variable: String = match __hyperlane_route_params.get(#key_ref).cloned() {
                        ::core::option::Option::Some(__hyperlane_val) => __hyperlane_val,
                        ::core::option::Option::None => #context.get_route_param(#key_name),
                    };
                }
            })
            .collect();
        quote! {
            let __hyperlane_route_params: &::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #context.get_route_params();
            #(#statements)*
        }
    })
}

/// Gets all route parameters and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with route params extraction.
pub(crate) fn route_params_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_route_params: MultiRouteParamsData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_route_params.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_route_params.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #new_context.get_route_params();
            #(#rest)*
        }
    })
}

/// Gets request query parameter by key and assigns to specified variable.
/// Supports both single and multiple parameter extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with query param extraction.
pub(crate) fn try_get_request_query_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_query: MultiQueryData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        if multi_query.params.len() >= 2 {
            let tys: Vec<proc_macro2::TokenStream> = multi_query
                .params
                .iter()
                .map(|_: &(Expr, Ident)| quote! { Option<::std::collections::VecDeque<::std::string::String>> })
                .collect();
            let nones: Vec<proc_macro2::TokenStream> = multi_query
                .params
                .iter()
                .map(|_: &(Expr, Ident)| quote! { ::core::option::Option::None })
                .collect();
            let lookups: Vec<proc_macro2::TokenStream> = multi_query
                .params
                .iter()
                .map(|(key_name, _): &(Expr, Ident)| {
                    let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
                    quote! { __hyperlane_querys.get(#key_ref).cloned() }
                })
                .collect();
            let bindings: Vec<proc_macro2::TokenStream> = multi_query
                .params
                .iter()
                .enumerate()
                .map(|(idx, (_, variable)): (usize, &(Expr, Ident))| {
                    let index: Index = Index::from(idx);
                    quote! {
                        let #variable: Option<::std::collections::VecDeque<::std::string::String>> = __hyperlane_query_tuple.#index;
                    }
                })
                .collect();
            return quote! {
                let __hyperlane_query_tuple: (#(#tys),*) = {
                    let __hyperlane_querys: &::hyperlane::RequestQuerys = #context.get_request().get_querys();
                    if __hyperlane_querys.is_empty() {
                        (#(#nones),*)
                    } else {
                        (#(#lookups),*)
                    }
                };
                #(#bindings)*
            };
        }
        let (key_name, variable): &(Expr, Ident) = &multi_query.params[0];
        let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
        quote! {
            let #variable: Option<::std::collections::VecDeque<::std::string::String>> = #context.get_request().get_querys().get(#key_ref).cloned();
        }
    })
}

/// Gets request query parameter by key and assigns to specified variable.
/// Supports both single and multiple parameter extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with query param extraction.
pub(crate) fn request_query_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_query: MultiQueryData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_query
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
                quote! {
                    let #variable: ::std::collections::VecDeque<::std::string::String> =
                        match __hyperlane_querys.get(#key_ref).cloned() {
                            ::core::option::Option::Some(__hyperlane_val) => __hyperlane_val,
                            ::core::option::Option::None => #context.get_request().get_query(#key_name),
                        };
                }
            })
            .collect();
        quote! {
            let __hyperlane_querys: &::hyperlane::RequestQuerys = #context.get_request().get_querys();
            #(#statements)*
        }
    })
}

/// Gets all request query parameters and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with query params extraction.
pub(crate) fn request_querys_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_querys: MultiQuerysData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_querys.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_querys.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::hyperlane::RequestQuerys = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::hyperlane::RequestQuerys = #new_context.get_request().get_querys();
            #(#rest)*
        }
    })
}

/// Gets request header by key and assigns to specified variable.
/// Supports both single and multiple header extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with header extraction.
pub(crate) fn try_get_request_header_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_header: MultiHeaderData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let lowered_keys: Vec<(proc_macro2::TokenStream, bool)> = multi_header
            .params
            .iter()
            .map(|(key_name, _): &(Expr, Ident)| lower_header_key_tokens(key_name))
            .collect();
        let all_static: bool = lowered_keys
            .iter()
            .all(|(_, is_static): &(proc_macro2::TokenStream, bool)| *is_static);
        if all_static && multi_header.params.len() >= 2 {
            let tys: Vec<proc_macro2::TokenStream> = multi_header
                .params
                .iter()
                .map(|_: &(Expr, Ident)| quote! { Option<::std::string::String> })
                .collect();
            let nones: Vec<proc_macro2::TokenStream> = multi_header
                .params
                .iter()
                .map(|_: &(Expr, Ident)| quote! { ::core::option::Option::None })
                .collect();
            let lookups: Vec<proc_macro2::TokenStream> = lowered_keys
                .iter()
                .map(|(lowered, _): &(proc_macro2::TokenStream, bool)| {
                    quote! {
                        __hyperlane_headers
                            .get(#lowered)
                            .and_then(|__hyperlane_vals: &::std::collections::VecDeque<::std::string::String>| __hyperlane_vals.back().cloned())
                    }
                })
                .collect();
            let bindings: Vec<proc_macro2::TokenStream> = multi_header
                .params
                .iter()
                .enumerate()
                .map(|(idx, (_, variable)): (usize, &(Expr, Ident))| {
                    let index: Index = Index::from(idx);
                    quote! {
                        let #variable: Option<::std::string::String> = __hyperlane_hdr_tuple.#index;
                    }
                })
                .collect();
            return quote! {
                let __hyperlane_hdr_tuple: (#(#tys),*) = {
                    let __hyperlane_headers: &::hyperlane::RequestHeaders = #context.get_request().get_headers();
                    if __hyperlane_headers.is_empty() {
                        (#(#nones),*)
                    } else {
                        (#(#lookups),*)
                    }
                };
                #(#bindings)*
            };
        }
        let has_static: bool = lowered_keys
            .iter()
            .any(|(_, is_static): &(proc_macro2::TokenStream, bool)| *is_static);
        let bind_map: proc_macro2::TokenStream = if has_static {
            quote! {
                let __hyperlane_headers: &::hyperlane::RequestHeaders = #context.get_request().get_headers();
            }
        } else {
            quote! {}
        };
        let statements: Vec<proc_macro2::TokenStream> = multi_header
            .params
            .iter()
            .zip(lowered_keys.iter())
            .map(
                |((_, variable), (lowered, is_static_lower)): (
                    &(Expr, Ident),
                    &(proc_macro2::TokenStream, bool),
                )| {
                    if *is_static_lower {
                        quote! {
                            let #variable: Option<::std::string::String> = __hyperlane_headers
                                .get(#lowered)
                                .and_then(|__hyperlane_vals: &::std::collections::VecDeque<::std::string::String>| __hyperlane_vals.back().cloned());
                        }
                    } else {
                        quote! {
                            let #variable: Option<::std::string::String> = #context.get_request().try_get_header_back(#lowered);
                        }
                    }
                },
            )
            .collect();
        quote! {
            #bind_map
            #(#statements)*
        }
    })
}

/// Gets request header by key and assigns to specified variable.
/// Supports both single and multiple header extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with header extraction.
pub(crate) fn request_header_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_header: MultiHeaderData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let lowered_keys: Vec<(proc_macro2::TokenStream, bool)> = multi_header
            .params
            .iter()
            .map(|(key_name, _): &(Expr, Ident)| lower_header_key_tokens(key_name))
            .collect();
        let has_static: bool = lowered_keys
            .iter()
            .any(|(_, is_static): &(proc_macro2::TokenStream, bool)| *is_static);
        let bind_map: proc_macro2::TokenStream = if has_static {
            quote! {
                let __hyperlane_headers: &::hyperlane::RequestHeaders = #context.get_request().get_headers();
            }
        } else {
            quote! {}
        };
        let statements: Vec<proc_macro2::TokenStream> = multi_header
            .params
            .iter()
            .zip(lowered_keys.iter())
            .map(|((_, variable), (lowered, is_static_lower)): (&(Expr, Ident), &(proc_macro2::TokenStream, bool))| {
                if *is_static_lower {
                    quote! {
                        let #variable: ::std::string::String = match __hyperlane_headers
                            .get(#lowered)
                            .and_then(|__hyperlane_vals: &::std::collections::VecDeque<::std::string::String>| __hyperlane_vals.back().cloned())
                        {
                            ::core::option::Option::Some(__hyperlane_val) => __hyperlane_val,
                            ::core::option::Option::None => #context.get_request().get_header_back(#lowered),
                        };
                    }
                } else {
                    quote! {
                        let #variable: ::std::string::String = #context.get_request().get_header_back(#lowered);
                    }
                }
            })
            .collect();
        quote! {
            #bind_map
            #(#statements)*
        }
    })
}

/// Gets all request headers and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with headers extraction.
pub(crate) fn request_headers_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_headers: MultiHeadersData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_headers.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_headers.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::hyperlane::RequestHeaders = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::hyperlane::RequestHeaders = #new_context.get_request().get_headers();
            #(#rest)*
        }
    })
}

/// Emits single-pass cookie extraction statements for one or more `(key, variable)` bindings.
///
/// # Arguments
///
/// - `&Ident` - Context parameter identifier.
/// - `&[(Expr, Ident)]` - Cookie `(key, variable)` pairs.
/// - `bool` - `false` for `Option<String>` (`try_get_request_cookie`), `true` for `String` (`request_cookie`).
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Generated zero-uppercase-scan cookie extraction statements.
pub(crate) fn emit_cookie_extraction(
    context: &Ident,
    params: &[(Expr, Ident)],
    unwrap_missing: bool,
) -> proc_macro2::TokenStream {
    if params.len() >= 2 {
        let count: usize = params.len();
        let vars: Vec<&Ident> = params
            .iter()
            .map(|(_, variable): &(Expr, Ident)| variable)
            .collect();
        let tys: Vec<proc_macro2::TokenStream> = params
            .iter()
            .map(|_: &(Expr, Ident)| {
                if unwrap_missing {
                    quote! { ::std::string::String }
                } else {
                    quote! { Option<::std::string::String> }
                }
            })
            .collect();
        let empty_vals: Vec<proc_macro2::TokenStream> = params
            .iter()
            .map(|(key_name, _): &(Expr, Ident)| {
                if unwrap_missing {
                    quote! { #context.get_request().get_cookie(#key_name) }
                } else {
                    quote! { ::core::option::Option::None }
                }
            })
            .collect();
        let key_inits: Vec<proc_macro2::TokenStream> = params
            .iter()
            .map(|(key_name, _): &(Expr, Ident)| str_ref_expr_tokens(key_name))
            .collect();
        let fast_maps: Vec<proc_macro2::TokenStream> = params
            .iter()
            .enumerate()
            .map(|(idx, (key_name, _)): (usize, &(Expr, Ident))| {
                if unwrap_missing {
                    quote! {
                        match __hyperlane_found[#idx] {
                            ::core::option::Option::Some(__hyperlane_val) => {
                                ::std::borrow::ToOwned::to_owned(__hyperlane_val)
                            }
                            ::core::option::Option::None => #context.get_request().get_cookie(#key_name),
                        }
                    }
                } else {
                    quote! {
                        __hyperlane_found[#idx].map(::std::borrow::ToOwned::to_owned)
                    }
                }
            })
            .collect();
        let slow_takes: Vec<proc_macro2::TokenStream> = params
            .iter()
            .enumerate()
            .map(|(idx, (key_name, _)): (usize, &(Expr, Ident))| {
                if unwrap_missing {
                    quote! {
                        match __hyperlane_cookie_slots[#idx].take() {
                            ::core::option::Option::Some(__hyperlane_val) => __hyperlane_val,
                            ::core::option::Option::None => #context.get_request().get_cookie(#key_name),
                        }
                    }
                } else {
                    quote! { __hyperlane_cookie_slots[#idx].take() }
                }
            })
            .collect();
        return quote! {
            let (#(#vars),*): (#(#tys),*) = {
                let __hyperlane_headers: &::hyperlane::RequestHeaders = #context.get_request().get_headers();
                if __hyperlane_headers.is_empty() {
                    (#(#empty_vals),*)
                } else if let ::core::option::Option::Some(__hyperlane_vals) = __hyperlane_headers.get(::hyperlane::COOKIE) {
                    let __hyperlane_keys: [&str; #count] = [#(#key_inits),*];
                    if __hyperlane_vals.len() == 1 {
                        let __hyperlane_found: [::core::option::Option<&str>; #count] =
                            ::hyperlane::Cookie::find_values(&__hyperlane_vals[0], __hyperlane_keys);
                        (#(#fast_maps),*)
                    } else {
                        let mut __hyperlane_cookie_slots: [::core::option::Option<::std::string::String>; #count] =
                            [const { ::core::option::Option::None }; #count];
                        let mut __hyperlane_remaining: usize = #count;
                        for __hyperlane_hdr in __hyperlane_vals {
                            let __hyperlane_found: [::core::option::Option<&str>; #count] =
                                ::hyperlane::Cookie::find_values(__hyperlane_hdr, __hyperlane_keys);
                            let mut __hyperlane_k_idx: usize = 0;
                            while __hyperlane_k_idx < #count {
                                if __hyperlane_cookie_slots[__hyperlane_k_idx].is_none()
                                    && let ::core::option::Option::Some(__hyperlane_val) = __hyperlane_found[__hyperlane_k_idx]
                                {
                                    __hyperlane_cookie_slots[__hyperlane_k_idx] =
                                        ::core::option::Option::Some(::std::borrow::ToOwned::to_owned(__hyperlane_val));
                                    __hyperlane_remaining -= 1;
                                }
                                __hyperlane_k_idx += 1;
                            }
                            if __hyperlane_remaining == 0 {
                                break;
                            }
                        }
                        (#(#slow_takes),*)
                    }
                } else {
                    (#(#empty_vals),*)
                }
            };
        };
    }
    let (key_name, variable): &(Expr, Ident) = &params[0];
    let key_ref: proc_macro2::TokenStream = str_ref_expr_tokens(key_name);
    let lookup_expr: proc_macro2::TokenStream = quote! {
        #context
            .get_request()
            .get_headers()
            .get(::hyperlane::COOKIE)
            .and_then(|__hyperlane_vals: &::std::collections::VecDeque<::std::string::String>| {
                let __hyperlane_key: &str = #key_ref;
                if __hyperlane_vals.len() == 1 {
                    ::hyperlane::Cookie::find_value(&__hyperlane_vals[0], __hyperlane_key)
                } else {
                    let mut __hyperlane_match: ::core::option::Option<&str> = ::core::option::Option::None;
                    for __hyperlane_hdr in __hyperlane_vals {
                        if let ::core::option::Option::Some(__hyperlane_val) =
                            ::hyperlane::Cookie::find_value(__hyperlane_hdr, __hyperlane_key)
                        {
                            __hyperlane_match = ::core::option::Option::Some(__hyperlane_val);
                            break;
                        }
                    }
                    __hyperlane_match
                }
            })
            .map(::std::borrow::ToOwned::to_owned)
    };
    if unwrap_missing {
        quote! {
            let #variable: ::std::string::String = match #lookup_expr {
                ::core::option::Option::Some(__hyperlane_val) => __hyperlane_val,
                ::core::option::Option::None => #context.get_request().get_cookie(#key_name),
            };
        }
    } else {
        quote! {
            let #variable: Option<::std::string::String> = #lookup_expr;
        }
    }
}

/// Gets request cookie by key and assigns to specified variable.
/// Supports both single and multiple cookie extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with cookie extraction.
pub(crate) fn try_get_request_cookie_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_cookie: MultiCookieData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        emit_cookie_extraction(context, &multi_cookie.params, false)
    })
}

/// Gets request cookie by key and assigns to specified variable.
/// Supports both single and multiple cookie extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with cookie extraction.
pub(crate) fn request_cookie_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_cookie: MultiCookieData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        emit_cookie_extraction(context, &multi_cookie.params, true)
    })
}

/// Gets all request cookies and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with cookies extraction.
pub(crate) fn request_cookies_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_cookies: MultiCookiesData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let first: &Ident = &multi_cookies.first;
        let clones: Vec<proc_macro2::TokenStream> = multi_cookies
            .rest
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: ::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #first.clone();
                }
            })
            .collect();
        quote! {
            let #first: ::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #context.get_request().get_cookies();
            #(#clones)*
        }
    })
}

/// Gets request version and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with version extraction.
pub(crate) fn request_version_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_version: MultiRequestVersionData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_version.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_version.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::hyperlane::HttpVersion = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::hyperlane::HttpVersion = #new_context.get_request().get_version();
            #(#rest)*
        }
    })
}

/// Gets request path and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - The attribute token stream.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with path extraction.
pub(crate) fn request_path_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let multi_path: MultiRequestPathData = match parse2(attr) {
        Ok(data) => data,
        Err(err) => return err.to_compile_error(),
    };
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let first: &Ident = &multi_path.variables[0];
        let rest: Vec<proc_macro2::TokenStream> = multi_path.variables[1..]
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::std::string::String = #first;
                }
            })
            .collect();
        quote! {
            let #first: &::std::string::String = #new_context.get_request().get_path();
            #(#rest)*
        }
    })
}
