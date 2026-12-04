use super::*;

/// Gets raw request body and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with body extraction.
pub(crate) fn request_body_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_body: MultiRequestBodyData = parse_macro_input!(attr as MultiRequestBodyData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_body
            .variables
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::std::vec::Vec<u8> = #new_context.get_request().get_body();
                }
            })
            .collect();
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with JSON parsing.
pub(crate) fn request_body_json_result_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_body_json: MultiRequestBodyJsonData =
        parse_macro_input!(attr as MultiRequestBodyJsonData);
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with JSON parsing.
pub(crate) fn request_body_json_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_body_json: MultiRequestBodyJsonData =
        parse_macro_input!(attr as MultiRequestBodyJsonData);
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

/// Lowers a compile-time string literal header key to lowercase to hit the O(1) lookup path.
///
/// # Arguments
///
/// - `&Expr` - Candidate header key expression.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Lowercased string literal or original expression tokens.
fn lower_header_key_tokens(key_expr: &Expr) -> proc_macro2::TokenStream {
    if let Expr::Lit(expr_lit) = key_expr
        && let Lit::Str(lit_str) = &expr_lit.lit
    {
        let lowered: String = lit_str.value().to_ascii_lowercase();
        return quote! { #lowered };
    }
    quote! { #key_expr }
}

/// Gets request attribute by key and assigns to specified variable.
/// Supports both single and multiple attribute extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with attribute extraction.
pub(crate) fn try_get_attribute_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_attr: MultiAttributeData = parse_macro_input!(attr as MultiAttributeData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_attr
            .params
            .iter()
            .map(|(key_name, variable, type_name): &(Expr, Ident, Type)| {
                if let Some(preformatted) = try_preformat_external_attr_key(key_name) {
                    quote! {
                        let #variable: Option<#type_name> = #context
                            .get_attributes()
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
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request attribute by key and assigns to specified variable.
/// Supports both single and multiple attribute extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with attribute extraction.
pub(crate) fn attribute_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_attr: MultiAttributeData = parse_macro_input!(attr as MultiAttributeData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_attr
            .params
            .iter()
            .map(|(key_name, variable, type_name): &(Expr, Ident, Type)| {
                if let Some(preformatted) = try_preformat_external_attr_key(key_name) {
                    quote! {
                        let #variable: #type_name = #context
                            .get_attributes()
                            .get(#preformatted)
                            .and_then(|__hyperlane_attr: &::hyperlane::ArcAnySendSync| {
                                __hyperlane_attr.downcast_ref::<#type_name>()
                            })
                            .cloned()
                            .unwrap();
                    }
                } else {
                    quote! {
                        let #variable: #type_name = #context.get_attribute(&#key_name);
                    }
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets all request attributes and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with attributes extraction.
pub(crate) fn attributes_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_attrs: MultiAttributesData = parse_macro_input!(attr as MultiAttributesData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_attrs.variables.iter().map(|variable: &Ident| {
            quote! {
                let #variable: &::hyperlane::ThreadSafeAttributeStore = #new_context.get_attributes();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets panic data and assigns to specified variable wrapped in Option.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with panic data extraction.
pub(crate) fn try_get_task_panic_data_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_task_panic_data: MultiPanicData = parse_macro_input!(attr as MultiPanicData);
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with panic data extraction.
pub(crate) fn task_panic_data_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_task_panic_data: MultiPanicData = parse_macro_input!(attr as MultiPanicData);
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with request error data extraction.
pub(crate) fn try_get_request_error_data_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_error_data: MultiRequestErrorData = parse_macro_input!(attr as MultiRequestErrorData);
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with request error data extraction.
pub(crate) fn request_error_data_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_error_data: MultiRequestErrorData = parse_macro_input!(attr as MultiRequestErrorData);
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with route param extraction.
pub(crate) fn try_get_route_param_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_param: MultiRouteParamData = parse_macro_input!(attr as MultiRouteParamData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_param
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                quote! {
                    let #variable: Option<String> = #context.try_get_route_param(#key_name);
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
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with route param extraction.
pub(crate) fn route_param_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_param: MultiRouteParamData = parse_macro_input!(attr as MultiRouteParamData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_param
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                quote! {
                    let #variable: String = #context.get_route_param(#key_name);
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets all route parameters and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with route params extraction.
pub(crate) fn route_params_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_route_params: MultiRouteParamsData = parse_macro_input!(attr as MultiRouteParamsData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_route_params
            .variables
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #new_context.get_route_params();
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request query parameter by key and assigns to specified variable.
/// Supports both single and multiple parameter extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with query param extraction.
pub(crate) fn try_get_request_query_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_query: MultiQueryData = parse_macro_input!(attr as MultiQueryData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_query.params.iter().map(|(key_name, variable): &(Expr, Ident)| {
            quote! {
                let #variable: Option<::std::collections::VecDeque<::std::string::String>> = #context.get_request().try_get_query(#key_name);
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request query parameter by key and assigns to specified variable.
/// Supports both single and multiple parameter extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with query param extraction.
pub(crate) fn request_query_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_query: MultiQueryData = parse_macro_input!(attr as MultiQueryData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_query.params.iter().map(|(key_name, variable): &(Expr, Ident)| {
            quote! {
                let #variable: ::std::collections::VecDeque<::std::string::String> = #context.get_request().get_query(#key_name);
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets all request query parameters and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with query params extraction.
pub(crate) fn request_querys_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_querys: MultiQuerysData = parse_macro_input!(attr as MultiQuerysData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_querys.variables.iter().map(|variable: &Ident| {
            quote! {
                let #variable: &::hyperlane::RequestQuerys = #new_context.get_request().get_querys();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request header by key and assigns to specified variable.
/// Supports both single and multiple header extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with header extraction.
pub(crate) fn try_get_request_header_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_header: MultiHeaderData = parse_macro_input!(attr as MultiHeaderData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_header
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                let lowered: proc_macro2::TokenStream = lower_header_key_tokens(key_name);
                quote! {
                    let #variable: Option<::std::string::String> = #context.get_request().try_get_header_back(#lowered);
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request header by key and assigns to specified variable.
/// Supports both single and multiple header extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with header extraction.
pub(crate) fn request_header_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_header: MultiHeaderData = parse_macro_input!(attr as MultiHeaderData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_header
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                let lowered: proc_macro2::TokenStream = lower_header_key_tokens(key_name);
                quote! {
                    let #variable: ::std::string::String = #context.get_request().get_header_back(#lowered);
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets all request headers and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with headers extraction.
pub(crate) fn request_headers_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_headers: MultiHeadersData = parse_macro_input!(attr as MultiHeadersData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_headers.variables.iter().map(|variable: &Ident| {
            quote! {
                let #variable: &::hyperlane::RequestHeaders = #new_context.get_request().get_headers();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request cookie by key and assigns to specified variable.
/// Supports both single and multiple cookie extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with cookie extraction.
pub(crate) fn try_get_request_cookie_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_cookie: MultiCookieData = parse_macro_input!(attr as MultiCookieData);
    inject(position, item, |context: &Ident, _: &Ident| {
        if multi_cookie.params.len() >= 2 {
            let statements: Vec<proc_macro2::TokenStream> = multi_cookie
                .params
                .iter()
                .map(|(key_name, variable): &(Expr, Ident)| {
                    quote! {
                        let #variable: Option<::std::string::String> =
                            __hyperlane_cookie_values.and_then(
                                |__hyperlane_vals: &::std::collections::VecDeque<::std::string::String>| {
                                    let __hyperlane_key: &str =
                                        ::core::convert::AsRef::<str>::as_ref(&#key_name);
                                    for __hyperlane_hdr in __hyperlane_vals {
                                        if let Some(__hyperlane_found) =
                                            ::hyperlane::Cookie::find_value(__hyperlane_hdr, __hyperlane_key)
                                        {
                                            return Some(::std::borrow::ToOwned::to_owned(__hyperlane_found));
                                        }
                                    }
                                    None
                                },
                            );
                    }
                })
                .collect();
            return quote! {
                let __hyperlane_cookie_values: Option<&::std::collections::VecDeque<::std::string::String>> =
                    #context.get_request().get_headers().get(::hyperlane::COOKIE);
                #(#statements)*
            };
        }
        let statements: Vec<proc_macro2::TokenStream> = multi_cookie
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                quote! {
                    let #variable: Option<::std::string::String> = #context.get_request().try_get_cookie(#key_name);
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request cookie by key and assigns to specified variable.
/// Supports both single and multiple cookie extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with cookie extraction.
pub(crate) fn request_cookie_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_cookie: MultiCookieData = parse_macro_input!(attr as MultiCookieData);
    inject(position, item, |context: &Ident, _: &Ident| {
        if multi_cookie.params.len() >= 2 {
            let statements: Vec<proc_macro2::TokenStream> = multi_cookie
                .params
                .iter()
                .map(|(key_name, variable): &(Expr, Ident)| {
                    quote! {
                        let #variable: ::std::string::String =
                            __hyperlane_cookie_values
                                .and_then(
                                    |__hyperlane_vals: &::std::collections::VecDeque<::std::string::String>| {
                                        let __hyperlane_key: &str =
                                            ::core::convert::AsRef::<str>::as_ref(&#key_name);
                                        for __hyperlane_hdr in __hyperlane_vals {
                                            if let Some(__hyperlane_found) =
                                                ::hyperlane::Cookie::find_value(__hyperlane_hdr, __hyperlane_key)
                                            {
                                                return Some(::std::borrow::ToOwned::to_owned(__hyperlane_found));
                                            }
                                        }
                                        None
                                    },
                                )
                                .unwrap();
                    }
                })
                .collect();
            return quote! {
                let __hyperlane_cookie_values: Option<&::std::collections::VecDeque<::std::string::String>> =
                    #context.get_request().get_headers().get(::hyperlane::COOKIE);
                #(#statements)*
            };
        }
        let statements: Vec<proc_macro2::TokenStream> = multi_cookie
            .params
            .iter()
            .map(|(key_name, variable): &(Expr, Ident)| {
                quote! {
                    let #variable: ::std::string::String = #context.get_request().get_cookie(#key_name);
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets all request cookies and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with cookies extraction.
pub(crate) fn request_cookies_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_cookies: MultiCookiesData = parse_macro_input!(attr as MultiCookiesData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let statements: Vec<proc_macro2::TokenStream> = multi_cookies
            .variables
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: ::hyperlane::HashMapXxHash3_64<::std::string::String, ::std::string::String> = #context.get_request().get_cookies();
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request version and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with version extraction.
pub(crate) fn request_version_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_version: MultiRequestVersionData =
        parse_macro_input!(attr as MultiRequestVersionData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_version.variables.iter().map(|variable: &Ident| {
            quote! {
                let #variable: &::hyperlane::HttpVersion = #new_context.get_request().get_version();
            }
        }).collect();
        quote! {
            #(#statements)*
        }
    })
}

/// Gets request path and assigns to specified variable.
/// Supports both single and multiple variable extraction.
///
/// # Arguments
///
/// - `TokenStream` - The attribute token stream.
/// - `TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `TokenStream` - The expanded token stream with path extraction.
pub(crate) fn request_path_macro(
    attr: TokenStream,
    item: TokenStream,
    position: Position,
) -> TokenStream {
    let multi_path: MultiRequestPathData = parse_macro_input!(attr as MultiRequestPathData);
    inject(position, item, |context: &Ident, _: &Ident| {
        let new_context: proc_macro2::TokenStream = leak_context(false, context);
        let statements: Vec<proc_macro2::TokenStream> = multi_path
            .variables
            .iter()
            .map(|variable: &Ident| {
                quote! {
                    let #variable: &::std::string::String = #new_context.get_request().get_path();
                }
            })
            .collect();
        quote! {
            #(#statements)*
        }
    })
}
