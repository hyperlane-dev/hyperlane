use super::*;

#[test]
fn default_status_description_covers_all_standard_and_fallback_codes() {
    assert_eq!(default_status_description(200), "OK");
    assert_eq!(default_status_description(201), OA_DESC_CREATED);
    assert_eq!(default_status_description(202), OA_DESC_ACCEPTED);
    assert_eq!(default_status_description(204), OA_DESC_NO_CONTENT);
    assert_eq!(default_status_description(400), OA_DESC_BAD_REQUEST);
    assert_eq!(default_status_description(401), OA_DESC_UNAUTHORIZED);
    assert_eq!(default_status_description(403), OA_DESC_FORBIDDEN);
    assert_eq!(default_status_description(404), OA_DESC_NOT_FOUND);
    assert_eq!(default_status_description(500), OA_DESC_RESPONSE);
}

#[test]
fn openapi_attribute_parsers_cover_all_options_and_errors() {
    let empty: OpenApiAttrArgs = parse2(quote!()).unwrap();
    assert!(empty.path.is_none());
    assert!(!empty.deprecated);
    let full: OpenApiAttrArgs = parse2(quote!(
        path = "/users/{id}",
        method = "GET",
        methods("POST", "PUT"),
        summary = "User endpoint",
        description = "Detailed description",
        operation_id = "get_user",
        tag = "users",
        tags("v1", "public"),
        deprecated,
        request_body = "application/json",
        param(name = "id", location = "path", description = "User id"),
        param(name = "page", in = "query", required = false,),
        response(status = 200, description = "Success", content_type = "application/json",),
        response(status = 404)
    ))
    .unwrap();
    assert_eq!(full.methods, vec!["get", "post", "put"]);
    assert_eq!(full.tags, vec!["users", "v1", "public"]);
    assert!(full.deprecated);
    assert_eq!(full.params.len(), 2);
    assert!(full.params[0].required);
    assert!(!full.params[1].required);
    assert_eq!(full.responses.len(), 2);
    assert_eq!(full.responses[1].description, OA_DESC_NOT_FOUND);
    let explicit_false: OpenApiAttrArgs = parse2(quote!(deprecated = false,)).unwrap();
    assert!(!explicit_false.deprecated);
    assert!(parse2::<OpenApiAttrArgs>(quote!(unknown_opt = "x")).is_err());
    assert!(parse2::<OpenApiParamSpec>(quote!(location = "query")).is_err());
    assert!(parse2::<OpenApiParamSpec>(quote!(unknown = "x")).is_err());
    assert!(parse2::<OpenApiResponseSpec>(quote!(description = "x")).is_err());
    assert!(parse2::<OpenApiResponseSpec>(quote!(unknown = "x")).is_err());
}

#[test]
fn openapi_macro_on_fn_exercises_all_inferred_handler_attributes() {
    let decorated_fn: TokenStream = quote!(
        #[doc(hidden)]
        #[doc = include_str!("ignored")]
        #[doc = 123]
        #[doc = ""]
        #[doc = "Summary line\n\nBody line 1\nBody line 2"]
        #[is_get_method]
        #[is_post_method]
        #[is_put_method]
        #[is_delete_method]
        #[is_patch_method]
        #[is_head_method]
        #[is_options_method]
        #[methods]
        #[methods(get, "POST", 123, "   ", "get")]
        #[route_param]
        #[route_param("id" => id, USER_ID => uid, 123 => skipped, bare_token, "empty_tail" =>)]
        #[try_get_route_param("id" => id)]
        #[request_query]
        #[try_get_request_query]
        #[try_get_request_query("q" => q, "id" => q_id)]
        #[request_query("q" => q)]
        #[request_header]
        #[try_get_request_header]
        #[try_get_request_header("x-opt" => h1)]
        #[request_header("x-req" => h2)]
        #[request_cookie]
        #[try_get_request_cookie]
        #[try_get_request_cookie("c-opt" => c1)]
        #[request_cookie("c-req" => c2)]
        #[request_body_json]
        #[try_get_request_body_json]
        #[request_body_json_result]
        #[response_status_code]
        #[response_status_code(NOT_AN_INT)]
        #[response_status_code(99999)]
        #[response_status_code(201)]
        #[response_status_code(201)]
        #[prologue_macros]
        #[epilogue_macros(is_post_method, methods(put), response_status_code(204))]
        #[closed]
        async fn standalone_handler(_stream: &mut Stream, _ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let out: String = openapi_macro(
        quote!(
            path = "/fn",
            param(name = "q", location = "query", description = "search"),
            param(name = "q", location = "query"),
            response(
                status = 201,
                description = "Created item",
                content_type = "application/json"
            ),
            request_body = "text/plain"
        ),
        decorated_fn.clone(),
    )
    .to_string();
    assert!(out.contains("OpenApiEndpointMeta :: new"));
    assert!(out.contains("text/plain"));
    assert!(out.contains("Body line 1\\nBody line 2"));
    assert!(
        openapi_macro(quote!(), decorated_fn)
            .to_string()
            .contains("standalone function requires")
    );
    let one_line_doc_fn: TokenStream = quote!(
        #[doc = "Only summary"]
        async fn single_doc(_stream: &mut Stream, _ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let one_line_out: String = openapi_macro(quote!(path = "/one"), one_line_doc_fn).to_string();
    assert!(one_line_out.contains("Only summary"));
    assert!(one_line_out.contains("with_description (:: core :: option :: Option :: None)"));
}

#[test]
fn openapi_macro_covers_impl_struct_and_error_items() {
    let impl_with_docs: TokenStream = quote!(
        #[doc = "Impl summary\n\nImpl body"]
        impl ServerHook for MyRoute {
            const MARKER: usize = 1;

            async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
                Self
            }

            #[doc = "Handle summary\n\nHandle body"]
            #[is_post_method]
            async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
                Status::Continue
            }
        }
    );
    let impl_out: String = openapi_macro(quote!(methods("PATCH")), impl_with_docs).to_string();
    assert!(impl_out.contains("__HYPERLANE_ROUTE_PATH"));
    assert!(impl_out.contains("Handle summary"));
    assert!(impl_out.contains("patch"));
    let impl_no_docs: TokenStream = quote!(
        impl ServerHook for PlainRoute {
            async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
                Status::Continue
            }
        }
    );
    let plain_out: String = openapi_macro(quote!(path = "/plain"), impl_no_docs).to_string();
    assert!(plain_out.contains("\"/plain\""));
    let tuple_impl: TokenStream = quote!(
        impl ServerHook for (PlainRoute,) {
            async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
                Status::Continue
            }
        }
    );
    let tuple_out: String = openapi_macro(quote!(path = "/tuple"), tuple_impl).to_string();
    assert!(tuple_out.contains("with_operation_id (:: core :: option :: Option :: None)"));
    let struct_item: TokenStream = quote!(
        #[doc = ""]
        struct RouteStruct;
    );
    assert!(
        openapi_macro(quote!(), struct_item.clone())
            .to_string()
            .contains("__HYPERLANE_ROUTE_PATH")
    );
    assert!(
        openapi_macro(quote!(path = "/s"), struct_item)
            .to_string()
            .contains("\"/s\"")
    );
    assert!(
        openapi_macro(
            quote!(bad_key = "x"),
            quote!(
                struct S;
            )
        )
        .to_string()
        .contains("compile_error")
    );
    assert!(
        openapi_macro(quote!(), quote!(not valid item))
            .to_string()
            .contains("compile_error")
    );
    assert!(
        openapi_macro(
            quote!(),
            quote!(
                enum Unsupported {}
            )
        )
        .to_string()
        .contains("can only decorate")
    );
}
