use super::*;

/// Maps common HTTP status codes to default human-readable OpenAPI descriptions.
///
/// # Arguments
///
/// - `u16` - HTTP status code.
///
/// # Returns
///
/// - `&'static str` - Standard reason description.
pub(crate) fn default_status_description(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => OA_DESC_CREATED,
        202 => OA_DESC_ACCEPTED,
        204 => OA_DESC_NO_CONTENT,
        400 => OA_DESC_BAD_REQUEST,
        401 => OA_DESC_UNAUTHORIZED,
        403 => OA_DESC_FORBIDDEN,
        404 => OA_DESC_NOT_FOUND,
        _ => OA_DESC_RESPONSE,
    }
}

/// Extracts summary (first line) and optional multiline description from Rust `#[doc = "..."]` attributes.
///
/// # Arguments
///
/// - `&[Attribute]` - Attribute slice attached to a handler, impl block, or struct.
///
/// # Returns
///
/// - `(Option<String>, Option<String>)` - Tuple of `(summary, description)`.
fn extract_docs(attrs: &[Attribute]) -> (Option<String>, Option<String>) {
    let mut lines: Vec<String> = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident(OA_ATTR_DOC) {
            continue;
        }
        if let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(expr_lit) = &nv.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            for line in lit_str.value().lines() {
                lines.push(line.trim().to_owned());
            }
        }
    }
    let first_non_empty: Option<usize> = lines.iter().position(|l: &String| !l.is_empty());
    let Some(start) = first_non_empty else {
        return (None, None);
    };
    let summary: String = lines[start].clone();
    let rest_lines: Vec<String> = lines[start + 1..]
        .iter()
        .skip_while(|l: &&String| l.is_empty())
        .cloned()
        .collect();
    let description: Option<String> = if rest_lines.is_empty() {
        None
    } else {
        Some(rest_lines.join("\n"))
    };
    (Some(summary), description)
}

/// Adds a method string into `methods` if not already present.
///
/// # Arguments
///
/// - `&mut Vec<String>` - Target method list.
/// - `&str` - Lowercase HTTP method name.
fn push_unique_method(methods: &mut Vec<String>, method: &str) {
    let lower: String = method.trim().to_ascii_lowercase();
    if !lower.is_empty() && !methods.iter().any(|m: &String| m == &lower) {
        methods.push(lower);
    }
}

/// Adds or upgrades a parameter descriptor in `params` deduplicated by `(name, location)`.
///
/// # Arguments
///
/// - `&mut Vec<OpenApiParamSpec>` - Target parameter list.
/// - `OpenApiParamSpec` - Candidate parameter descriptor.
fn merge_param(params: &mut Vec<OpenApiParamSpec>, candidate: OpenApiParamSpec) {
    if let Some(existing) = params.iter_mut().find(|p: &&mut OpenApiParamSpec| {
        p.name == candidate.name && p.location == candidate.location
    }) {
        existing.required = existing.required || candidate.required;
        if candidate.description.is_some() {
            existing.description = candidate.description;
        }
        return;
    }
    params.push(candidate);
}

/// Checks whether an attribute list contains a standard Rust `#[deprecated]` attribute.
///
/// # Arguments
///
/// - `&[Attribute]` - Attribute slice to inspect.
///
/// # Returns
///
/// - `bool` - `true` when `#[deprecated]` is present.
fn has_deprecated_attr(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr: &Attribute| attr.path().is_ident(OA_KEY_DEPRECATED))
}

/// Resolves a header value expression to a known MIME content-type string when static.
///
/// # Arguments
///
/// - `&Expr` - Response header value expression.
///
/// # Returns
///
/// - `Option<String>` - Resolved media type string if statically known.
fn resolve_content_type_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(lit_str),
            ..
        }) => Some(lit_str.value()),
        Expr::Path(expr_path) => {
            let ident: String = expr_path
                .path
                .segments
                .last()
                .map(|seg: &PathSegment| seg.ident.to_string())
                .unwrap_or_default();
            match ident.as_str() {
                OA_CONST_APPLICATION_JSON => Some(OA_CONTENT_JSON.to_owned()),
                OA_CONST_TEXT_PLAIN => Some(OA_CONTENT_TEXT_PLAIN.to_owned()),
                OA_CONST_TEXT_HTML => Some(OA_CONTENT_TEXT_HTML.to_owned()),
                OA_CONST_APPLICATION_XML => Some(OA_CONTENT_XML.to_owned()),
                OA_CONST_TEXT_EVENT_STREAM => Some(OA_CONTENT_EVENT_STREAM.to_owned()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Checks whether a header key expression refers to `Content-Type`.
///
/// # Arguments
///
/// - `&Expr` - Response header key expression.
///
/// # Returns
///
/// - `bool` - `true` when the key matches `"content-type"` (case-insensitive) or `CONTENT_TYPE`.
fn is_content_type_key_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(lit_str),
            ..
        }) => lit_str.value().eq_ignore_ascii_case(OA_HEADER_CONTENT_TYPE),
        Expr::Path(expr_path) => expr_path
            .path
            .segments
            .last()
            .is_some_and(|seg: &PathSegment| seg.ident == OA_CONST_CONTENT_TYPE),
        _ => false,
    }
}

/// Renders an optional [`OpenApiSchemaSource`] into a compile-time `Option<&'static str>` token stream.
///
/// # Arguments
///
/// - `Option<&OpenApiSchemaSource>` - Optional schema source.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Hygienic compile-time `Option<&'static str>` expression.
fn schema_source_tokens(source: Option<&OpenApiSchemaSource>) -> proc_macro2::TokenStream {
    match source {
        Some(OpenApiSchemaSource::Type(ty)) => {
            quote! { ::core::option::Option::Some(<#ty>::OPENAPI_SCHEMA_JSON) }
        }
        Some(OpenApiSchemaSource::Json(json)) => {
            quote! { ::core::option::Option::Some(#json) }
        }
        None => quote! { ::core::option::Option::None },
    }
}

/// Adds a response status descriptor if that status code is not already present.
///
/// # Arguments
///
/// - `&mut Vec<OpenApiResponseSpec>` - Target response list.
/// - `OpenApiResponseSpec` - Candidate response descriptor.
fn merge_response(responses: &mut Vec<OpenApiResponseSpec>, candidate: OpenApiResponseSpec) {
    if let Some(existing) = responses
        .iter_mut()
        .find(|r: &&mut OpenApiResponseSpec| r.status == candidate.status)
    {
        existing.description = candidate.description;
        if candidate.content_type.is_some() {
            existing.content_type = candidate.content_type;
        }
        if candidate.schema.is_some() {
            existing.schema = candidate.schema;
        }
        return;
    }
    responses.push(candidate);
}

/// Extracts parameter key strings from `"key" => var` or `IDENT => var` token pairs.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - Macro argument tokens.
///
/// # Returns
///
/// - `Vec<String>` - Extracted parameter key names.
fn extract_arrow_keys(tokens: proc_macro2::TokenStream) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let _: Result<()> = (|input: ParseStream<'_>| -> Result<()> {
        while !input.is_empty() {
            let key_opt: Option<String> = if input.peek(LitStr) {
                let lit: LitStr = input.parse()?;
                Some(lit.value())
            } else if input.peek(Ident) {
                let ident: Ident = input.parse()?;
                Some(ident.to_string().to_ascii_lowercase().replace('_', "-"))
            } else {
                let _: TokenTree = input.parse()?;
                None
            };
            if input.peek(Token![=>]) {
                let _: Token![=>] = input.parse()?;
                if let Some(k) = key_opt {
                    keys.push(k);
                }
                while !input.is_empty() && !input.peek(Token![,]) {
                    let _: TokenTree = input.parse()?;
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
        }
        Ok(())
    })
    .parse2(tokens);
    keys
}

/// Inspects a single Hyperlane handler macro invocation and records inferred OpenAPI metadata.
///
/// # Arguments
///
/// - `&str` - Last path segment of the macro name.
/// - `Option<proc_macro2::TokenStream>` - Optional parenthesized argument tokens.
/// - `&mut Vec<String>` - Inferred HTTP methods accumulator.
/// - `&mut Vec<OpenApiParamSpec>` - Inferred parameters accumulator.
/// - `&mut Vec<OpenApiResponseSpec>` - Inferred responses accumulator.
/// - `&mut Option<String>` - Inferred request body content type slot.
/// - `&mut Option<String>` - Inferred default response content type slot.
fn inspect_single_macro(
    name: &str,
    arg_tokens: Option<proc_macro2::TokenStream>,
    methods: &mut Vec<String>,
    params: &mut Vec<OpenApiParamSpec>,
    responses: &mut Vec<OpenApiResponseSpec>,
    request_body: &mut Option<String>,
    response_content_type: &mut Option<String>,
) {
    match name {
        OA_MACRO_IS_GET => push_unique_method(methods, "get"),
        OA_MACRO_IS_POST => push_unique_method(methods, OA_HTTP_POST),
        OA_MACRO_IS_PUT => push_unique_method(methods, "put"),
        OA_MACRO_IS_DELETE => push_unique_method(methods, OA_HTTP_DELETE),
        OA_MACRO_IS_PATCH => push_unique_method(methods, OA_HTTP_PATCH),
        OA_MACRO_IS_HEAD => push_unique_method(methods, OA_HTTP_HEAD),
        OA_MACRO_IS_OPTIONS => push_unique_method(methods, OA_HTTP_OPTIONS),
        OA_MACRO_IS_CONNECT => push_unique_method(methods, OA_HTTP_CONNECT),
        OA_MACRO_IS_TRACE => push_unique_method(methods, OA_HTTP_TRACE),
        OA_KEY_METHODS => {
            if let Some(toks) = arg_tokens {
                let _: Result<()> = (|input: ParseStream<'_>| -> Result<()> {
                    while !input.is_empty() {
                        if input.peek(Ident) {
                            let id: Ident = input.parse()?;
                            push_unique_method(methods, &id.to_string());
                        } else if input.peek(LitStr) {
                            let lit: LitStr = input.parse()?;
                            push_unique_method(methods, &lit.value());
                        } else {
                            let _: TokenTree = input.parse()?;
                        }
                        if input.peek(Token![,]) {
                            let _: Token![,] = input.parse()?;
                        }
                    }
                    Ok(())
                })
                .parse2(toks);
            }
        }
        OA_MACRO_ROUTE_PARAM | OA_MACRO_TRY_ROUTE_PARAM => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_KEY_PATH.to_owned(),
                            required: true,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_REQ_QUERY => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_LOC_QUERY.to_owned(),
                            required: true,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_TRY_REQ_QUERY => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_LOC_QUERY.to_owned(),
                            required: false,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_REQ_HEADER => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_LOC_HEADER.to_owned(),
                            required: true,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_TRY_REQ_HEADER => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_LOC_HEADER.to_owned(),
                            required: false,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_REQ_COOKIE => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_LOC_COOKIE.to_owned(),
                            required: true,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_TRY_REQ_COOKIE => {
            if let Some(toks) = arg_tokens {
                for key in extract_arrow_keys(toks) {
                    merge_param(
                        params,
                        OpenApiParamSpec {
                            name: key,
                            location: OA_LOC_COOKIE.to_owned(),
                            required: false,
                            description: None,
                        },
                    );
                }
            }
        }
        OA_MACRO_REQ_BODY => {
            if request_body.is_none() {
                *request_body = Some(OA_CONTENT_OCTET_STREAM.to_owned());
            }
        }
        OA_MACRO_REQ_BODY_JSON | OA_MACRO_TRY_REQ_BODY_JSON | OA_MACRO_REQ_BODY_JSON_RES => {
            *request_body = Some(OA_CONTENT_JSON.to_owned());
        }
        OA_MACRO_RESP_STATUS => {
            if let Some(toks) = arg_tokens
                && let Ok(lit) = parse2::<LitInt>(toks)
                && let Ok(code) = lit.base10_parse::<u16>()
            {
                merge_response(
                    responses,
                    OpenApiResponseSpec {
                        status: code,
                        description: default_status_description(code).to_owned(),
                        content_type: None,
                        schema: None,
                    },
                );
            }
        }
        OA_MACRO_RESP_HEADER => {
            if let Some(toks) = arg_tokens
                && let Ok(header_data) = parse2::<ResponseHeaderData>(toks)
                && is_content_type_key_expr(&header_data.key)
                && let Some(ct) = resolve_content_type_expr(&header_data.value)
            {
                *response_content_type = Some(ct);
            }
        }
        OA_MACRO_PROLOGUE | OA_MACRO_EPILOGUE => {
            if let Some(toks) = arg_tokens {
                let _: Result<()> = (|input: ParseStream<'_>| -> Result<()> {
                    while !input.is_empty() {
                        let nested_path: Path = input.parse()?;
                        let nested_name: String = nested_path
                            .segments
                            .last()
                            .map(|seg: &PathSegment| seg.ident.to_string())
                            .unwrap_or_default();
                        let nested_args: Option<proc_macro2::TokenStream> = if input.peek(Paren) {
                            let inner: ParseBuffer<'_>;
                            let _: Paren = parenthesized!(inner in input);
                            Some(inner.parse::<proc_macro2::TokenStream>()?)
                        } else {
                            None
                        };
                        inspect_single_macro(
                            &nested_name,
                            nested_args,
                            methods,
                            params,
                            responses,
                            request_body,
                            response_content_type,
                        );
                        if input.peek(Token![,]) {
                            let _: Token![,] = input.parse()?;
                        }
                    }
                    Ok(())
                })
                .parse2(toks);
            }
        }
        _ => {}
    }
}

/// Scans an attribute list (such as attributes on `fn handle`) for Hyperlane handler macros.
///
/// # Arguments
///
/// - `&[Attribute]` - Attributes attached to a handler function.
/// - `&mut Vec<String>` - Inferred HTTP methods accumulator.
/// - `&mut Vec<OpenApiParamSpec>` - Inferred parameters accumulator.
/// - `&mut Vec<OpenApiResponseSpec>` - Inferred responses accumulator.
/// - `&mut Option<String>` - Inferred request body media type slot.
/// - `&mut Option<String>` - Inferred default response content type slot.
fn inspect_handler_attrs(
    attrs: &[Attribute],
    methods: &mut Vec<String>,
    params: &mut Vec<OpenApiParamSpec>,
    responses: &mut Vec<OpenApiResponseSpec>,
    request_body: &mut Option<String>,
    response_content_type: &mut Option<String>,
) {
    for attr in attrs {
        let macro_name: String = attr
            .path()
            .segments
            .last()
            .map(|seg: &PathSegment| seg.ident.to_string())
            .unwrap_or_default();
        let arg_tokens: Option<proc_macro2::TokenStream> = match &attr.meta {
            Meta::List(list) => Some(list.tokens.clone()),
            _ => None,
        };
        inspect_single_macro(
            &macro_name,
            arg_tokens,
            methods,
            params,
            responses,
            request_body,
            response_content_type,
        );
    }
}

/// Builds the zero-runtime-overhead static `inventory::submit!` registration tokens.
///
/// # Arguments
///
/// - `&ResolvedOpenApiMeta` - Resolved compile-time OpenAPI metadata.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Hygienic static `inventory::submit!` block.
fn build_inventory_submission(meta: &ResolvedOpenApiMeta) -> proc_macro2::TokenStream {
    let path_expr: &proc_macro2::TokenStream = &meta.path_expr;
    let method_lits: Vec<&str> = meta.methods.iter().map(String::as_str).collect();
    let summary: &str = meta.summary.as_str();
    let tag_lits: Vec<&str> = meta.tags.iter().map(String::as_str).collect();
    let deprecated: bool = meta.deprecated;
    let desc_tokens: proc_macro2::TokenStream = match meta.description.as_deref() {
        Some(d) => quote! { ::core::option::Option::Some(#d) },
        None => quote! { ::core::option::Option::None },
    };
    let op_id_tokens: proc_macro2::TokenStream = match meta.operation_id.as_deref() {
        Some(id) => quote! { ::core::option::Option::Some(#id) },
        None => quote! { ::core::option::Option::None },
    };
    let req_body_tokens: proc_macro2::TokenStream = match meta.request_body.as_deref() {
        Some(ct) => quote! { ::core::option::Option::Some(#ct) },
        None => quote! { ::core::option::Option::None },
    };
    let req_schema_tokens: proc_macro2::TokenStream =
        schema_source_tokens(meta.request_body_schema.as_ref());
    let param_tokens: Vec<proc_macro2::TokenStream> = meta
        .params
        .iter()
        .map(|p: &OpenApiParamSpec| {
            let p_name: &str = p.name.as_str();
            let p_loc: &str = p.location.as_str();
            let p_req: bool = p.required;
            let p_desc: proc_macro2::TokenStream = match p.description.as_deref() {
                Some(d) => quote! { ::core::option::Option::Some(#d) },
                None => quote! { ::core::option::Option::None },
            };
            quote! {
                ::hyperlane::OpenApiParamMeta::new(#p_name, #p_loc, #p_req, #p_desc)
            }
        })
        .collect();
    let resp_tokens: Vec<proc_macro2::TokenStream> = meta
        .responses
        .iter()
        .map(|r: &OpenApiResponseSpec| {
            let r_status: u16 = r.status;
            let r_desc: &str = r.description.as_str();
            let r_ct: proc_macro2::TokenStream = match r.content_type.as_deref() {
                Some(ct) => quote! { ::core::option::Option::Some(#ct) },
                None => quote! { ::core::option::Option::None },
            };
            let r_schema: proc_macro2::TokenStream = schema_source_tokens(r.schema.as_ref());
            quote! {
                ::hyperlane::OpenApiResponseMeta::new(#r_status, #r_desc, #r_ct)
                    .with_schema(#r_schema)
            }
        })
        .collect();
    quote! {
        ::hyperlane::inventory::submit! {
            ::hyperlane::OpenApiEndpointMeta::new(#path_expr, &[#(#method_lits),*], #summary)
                .with_description(#desc_tokens)
                .with_operation_id(#op_id_tokens)
                .with_tags(&[#(#tag_lits),*])
                .with_parameters(&[#(#param_tokens),*])
                .with_responses(&[#(#resp_tokens),*])
                .with_request_body_content_type(#req_body_tokens)
                .with_request_body_schema(#req_schema_tokens)
                .with_deprecated(#deprecated)
        }
    }
}

/// Internal implementation for the zero-runtime-overhead `#[openapi(...)]` attribute macro.
///
/// Leaves the decorated `impl ServerHook`, `struct`, or `fn` runtime code completely unchanged
/// and emits only a static `inventory::submit!` descriptor read on demand at spec-generation time.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - Attribute metadata overrides.
/// - `proc_macro2::TokenStream` - Decorated `impl`, `struct`, or `fn` item.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - Original item unchanged plus static OpenAPI inventory registration.
pub(crate) fn openapi_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> proc_macro2::TokenStream {
    let args: OpenApiAttrArgs = match parse2(attr) {
        Ok(args) => args,
        Err(err) => return err.to_compile_error(),
    };
    let parsed_item: Item = match parse2(item) {
        Ok(item) => item,
        Err(err) => return err.to_compile_error(),
    };
    let mut methods: Vec<String> = Vec::new();
    let mut params: Vec<OpenApiParamSpec> = Vec::new();
    let mut responses: Vec<OpenApiResponseSpec> = Vec::new();
    let mut request_body: Option<String> = None;
    let mut inferred_resp_ct: Option<String> = None;
    let mut rust_deprecated: bool;
    let doc_summary: Option<String>;
    let doc_description: Option<String>;
    let mut default_op_id: Option<String> = None;
    let path_expr: proc_macro2::TokenStream = match &parsed_item {
        Item::Impl(item_impl) => {
            rust_deprecated = has_deprecated_attr(&item_impl.attrs);
            let (mut sum, mut desc): (Option<String>, Option<String>) =
                extract_docs(&item_impl.attrs);
            for impl_item in &item_impl.items {
                if let ImplItem::Fn(method_fn) = impl_item
                    && method_fn.sig.ident == OA_HANDLE_FN_NAME
                {
                    rust_deprecated = rust_deprecated || has_deprecated_attr(&method_fn.attrs);
                    let (fn_sum, fn_desc): (Option<String>, Option<String>) =
                        extract_docs(&method_fn.attrs);
                    if fn_sum.is_some() {
                        sum = fn_sum;
                    }
                    if fn_desc.is_some() {
                        desc = fn_desc;
                    }
                    inspect_handler_attrs(
                        &method_fn.attrs,
                        &mut methods,
                        &mut params,
                        &mut responses,
                        &mut request_body,
                        &mut inferred_resp_ct,
                    );
                }
            }
            doc_summary = sum;
            doc_description = desc;
            let self_ty: &Type = &item_impl.self_ty;
            if let Type::Path(tp) = self_ty {
                default_op_id = tp
                    .path
                    .segments
                    .last()
                    .map(|seg: &PathSegment| seg.ident.to_string());
            }
            match &args.path {
                Some(expr) => quote! { #expr },
                None => quote! { <#self_ty>::__HYPERLANE_ROUTE_PATH },
            }
        }
        Item::Struct(item_struct) => {
            rust_deprecated = has_deprecated_attr(&item_struct.attrs);
            let (sum, desc): (Option<String>, Option<String>) = extract_docs(&item_struct.attrs);
            doc_summary = sum;
            doc_description = desc;
            let ident: &Ident = &item_struct.ident;
            default_op_id = Some(ident.to_string());
            match &args.path {
                Some(expr) => quote! { #expr },
                None => quote! { <#ident>::__HYPERLANE_ROUTE_PATH },
            }
        }
        Item::Fn(item_fn) => {
            rust_deprecated = has_deprecated_attr(&item_fn.attrs);
            let (sum, desc): (Option<String>, Option<String>) = extract_docs(&item_fn.attrs);
            doc_summary = sum;
            doc_description = desc;
            default_op_id = Some(item_fn.sig.ident.to_string());
            inspect_handler_attrs(
                &item_fn.attrs,
                &mut methods,
                &mut params,
                &mut responses,
                &mut request_body,
                &mut inferred_resp_ct,
            );
            match &args.path {
                Some(expr) => quote! { #expr },
                None => {
                    return Error::new(
                        item_fn.sig.ident.span(),
                        "#[openapi] on a standalone function requires `path = \"/...\"`",
                    )
                    .to_compile_error();
                }
            }
        }
        other => {
            return Error::new(
                Span::call_site(),
                format!(
                    "#[openapi] can only decorate `impl ServerHook`, `struct`, or `fn`, found unexpected item {:?}",
                    quote! { #other }.to_string()
                ),
            )
            .to_compile_error();
        }
    };
    if !args.methods.is_empty() {
        methods.clear();
        for m in &args.methods {
            push_unique_method(&mut methods, m);
        }
    }
    if methods.is_empty() {
        push_unique_method(&mut methods, "get");
    }
    for p in args.params {
        merge_param(&mut params, p);
    }
    for r in args.responses {
        merge_response(&mut responses, r);
    }
    if responses.is_empty() {
        responses.push(OpenApiResponseSpec {
            status: 200,
            description: default_status_description(200).to_owned(),
            content_type: inferred_resp_ct.clone(),
            schema: None,
        });
    } else if let Some(ct) = inferred_resp_ct {
        for resp in &mut responses {
            if resp.content_type.is_none() {
                resp.content_type = Some(ct.clone());
            }
        }
    }
    if let Some(explicit_ct) = args.request_body {
        request_body = Some(explicit_ct);
    } else if args.request_schema.is_some() && request_body.is_none() {
        request_body = Some(OA_CONTENT_JSON.to_owned());
    }
    let final_summary: String = args
        .summary
        .or(doc_summary)
        .or_else(|| default_op_id.clone())
        .unwrap_or_default();
    let final_description: Option<String> = args.description.or(doc_description);
    let final_op_id: Option<String> = args.operation_id.or(default_op_id);
    let final_deprecated: bool = args.deprecated.unwrap_or(rust_deprecated);
    let resolved: ResolvedOpenApiMeta = ResolvedOpenApiMeta {
        path_expr,
        methods,
        summary: final_summary,
        description: final_description,
        operation_id: final_op_id,
        tags: args.tags,
        params,
        responses,
        request_body,
        request_body_schema: args.request_schema,
        deprecated: final_deprecated,
    };
    let submission: proc_macro2::TokenStream = build_inventory_submission(&resolved);
    quote! {
        #parsed_item
        #submission
    }
}
