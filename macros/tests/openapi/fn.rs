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
    assert!(empty.deprecated.is_none());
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
    assert_eq!(full.deprecated, Some(true));
    assert_eq!(full.params.len(), 2);
    assert!(full.params[0].required);
    assert!(!full.params[1].required);
    assert_eq!(full.responses.len(), 2);
    assert_eq!(full.responses[1].description, OA_DESC_NOT_FOUND);
    let explicit_false: OpenApiAttrArgs = parse2(quote!(deprecated = false,)).unwrap();
    assert_eq!(explicit_false.deprecated, Some(false));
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

#[test]
fn openapi_macro_supports_schemas_connect_trace_content_type_raw_body_and_rust_deprecated() {
    let handler_fn: TokenStream = quote!(
        #[deprecated]
        #[is_connect_method]
        #[is_trace_method]
        #[request_body(raw)]
        #[response_header("Content-Type" => "application/json")]
        async fn raw_handler(_stream: &mut Stream, _ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let out: String = openapi_macro(
        quote!(
            path = "/raw",
            request_schema = CreateUserReq,
            response(status = 201, description = "Created", schema = UserResp),
            response(status = 400, schema_json = "{\"type\":\"object\"}")
        ),
        handler_fn.clone(),
    )
    .to_string();
    assert!(out.contains("connect"));
    assert!(out.contains("trace"));
    assert!(out.contains("with_deprecated (true)"));
    assert!(out.contains("with_request_body_schema"));
    assert!(out.contains("CreateUserReq > :: OPENAPI_SCHEMA_JSON"));
    assert!(out.contains("UserResp > :: OPENAPI_SCHEMA_JSON"));
    assert!(out.contains("with_schema"));
    let override_not_dep: String = openapi_macro(
        quote!(
            path = "/raw2",
            deprecated = false,
            request_schema_json = "{\"type\":\"string\"}"
        ),
        handler_fn,
    )
    .to_string();
    assert!(override_not_dep.contains("with_deprecated (false)"));
    assert!(override_not_dep.contains("application/json"));
    let raw_only: TokenStream = quote!(
        #[request_body_json(p: MyBody)]
        #[request_body(raw)]
        #[response_header]
        #[response_header(bad)]
        #[response_header(123 => "application/json")]
        #[response_header(CONTENT_TYPE => 123)]
        #[response_header(CONTENT_TYPE => UNKNOWN_MIME)]
        #[response_header(CONTENT_TYPE => APPLICATION_JSON)]
        #[response_header(CONTENT_TYPE => TEXT_HTML)]
        #[response_header(CONTENT_TYPE => APPLICATION_XML)]
        #[response_header(CONTENT_TYPE => TEXT_EVENT_STREAM)]
        #[response_header(CONTENT_TYPE => TEXT_PLAIN)]
        async fn raw_only_fn(_stream: &mut Stream, _ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let raw_only_out: String =
        openapi_macro(quote!(path = "/bin", response(status = 200)), raw_only).to_string();
    assert!(raw_only_out.contains("application/json"));
    assert!(raw_only_out.contains("text/plain"));
    let pure_raw: TokenStream = quote!(
        #[request_body(raw)]
        async fn pure_raw_fn(_stream: &mut Stream, _ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    assert!(
        openapi_macro(quote!(path = "/raw_bin"), pure_raw)
            .to_string()
            .contains("application/octet-stream")
    );
    let schema_only_fn: TokenStream = quote!(
        async fn schema_only(_stream: &mut Stream, _ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let schema_only_out: String = openapi_macro(
        quote!(path = "/so", request_schema = CreateUserReq),
        schema_only_fn,
    )
    .to_string();
    assert!(schema_only_out.contains("application/json"));
    let deprecated_handle_impl: TokenStream = quote!(
        impl ServerHook for DepHandleRoute {
            #[deprecated]
            #[response_status_code(201)]
            #[response_header("content-type" => "application/json")]
            async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
                Status::Continue
            }
        }
    );
    let dep_impl_out: String = openapi_macro(
        quote!(
            path = "/dep",
            response(status = 204, content_type = "text/plain")
        ),
        deprecated_handle_impl,
    )
    .to_string();
    assert!(dep_impl_out.contains("with_deprecated (true)"));
    assert!(dep_impl_out.contains("application/json"));
    assert!(dep_impl_out.contains("text/plain"));
    let deprecated_outer_impl: TokenStream = quote!(
        #[deprecated]
        impl ServerHook for DepOuterRoute {
            async fn handle(self, _stream: &mut Stream, _ctx: &mut Context) -> Status {
                Status::Continue
            }
        }
    );
    let dep_outer_out: String =
        openapi_macro(quote!(path = "/dep-outer"), deprecated_outer_impl).to_string();
    assert!(dep_outer_out.contains("with_deprecated (true)"));
    let untouched_item: TokenStream = quote!(
        impl ServerHook for ZeroOverheadRoute {
            async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
                Self
            }
            #[is_get_method]
            async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
                ctx.get_mut_response().set_body("ok");
                Status::Continue
            }
        }
    );
    let expanded: String =
        openapi_macro(quote!(path = "/zero"), untouched_item.clone()).to_string();
    let expected_prefix: String = untouched_item.to_string();
    assert!(expanded.starts_with(&expected_prefix));
}

#[test]
fn openapi_schema_derive_covers_structs_enums_types_attrs_and_errors() {
    assert_eq!(apply_rename_all("UserName", Some("lowercase")), "username");
    assert_eq!(apply_rename_all("UserName", Some("UPPERCASE")), "USERNAME");
    assert_eq!(
        apply_rename_all("UserName", Some("snake_case")),
        "user_name"
    );
    assert_eq!(
        apply_rename_all("user_name", Some("SCREAMING_SNAKE_CASE")),
        "USER_NAME"
    );
    assert_eq!(
        apply_rename_all("user_name", Some("kebab-case")),
        "user-name"
    );
    assert_eq!(
        apply_rename_all("_user__name-", Some("camelCase")),
        "userName"
    );
    assert_eq!(
        apply_rename_all("user-name", Some("PascalCase")),
        "UserName"
    );
    assert_eq!(apply_rename_all("user_name", Some("unknown")), "user_name");
    assert_eq!(apply_rename_all("user_name", None), "user_name");
    let named_struct: TokenStream = quote!(
        #[doc(hidden)]
        #[doc = DOC_CONST]
        #[doc = 123]
        #[doc = "   "]
        #[doc = "User \"quoted\" \\ \n\r\t\u{0001} payload"]
        #[serde(rename_all = "camelCase", deny_unknown_fields, tag = "kind")]
        #[openapi_schema(description = "Override \"desc\" \\ \n\r\t\u{0001}", extra = 1)]
        struct CreateUser<'a> {
            #[doc = "Full user name"]
            #[serde(default)]
            user_name: String,
            #[openapi_schema(
                format = "email",
                example = "a@b.com",
                description = "Email addr",
                extra = 2
            )]
            #[serde(default = "default_email")]
            email_addr: &'a str,
            age: Option<u32>,
            score: f64,
            ratio: f32,
            signed_small: i32,
            signed_big: i64,
            unsigned_big: u64,
            active: bool,
            tags: Vec<String>,
            slice_ref: &'a [u8],
            fixed_arr: [u8; 4],
            cow_str: Cow<'a, str>,
            meta: HashMap<String, i32>,
            raw_json: ::serde_json::Value,
            empty_unit: (),
            pair_tuple: (String, bool),
            boxed: Box<String>,
            bare_opt: Option,
            bare_vec: Vec,
            bare_map: HashMap,
            bare_box: Box,
            fn_ptr: fn() -> u32,
            nested: CustomChild,
            #[serde(rename = "custom_key")]
            #[openapi_schema(nullable)]
            opt_note: Option<String>,
            #[serde(skip)]
            hidden_serde: String,
            #[serde(skip_serializing)]
            hidden_ser: String,
            #[serde(skip_deserializing)]
            hidden_de: String,
            #[openapi_schema(skip)]
            hidden_oa: String,
        }
    );
    let named_out: String = openapi_schema_derive_macro(named_struct).to_string();
    assert!(named_out.contains("OPENAPI_SCHEMA_NAME"));
    assert!(named_out.contains("OPENAPI_SCHEMA_JSON"));
    assert!(named_out.contains("userName"));
    assert!(named_out.contains("custom_key"));
    assert!(named_out.contains("anyOf"));
    assert!(named_out.contains("\\\\u0001"));
    assert!(!named_out.contains("hidden_serde"));
    assert!(!named_out.contains("hidden_ser"));
    assert!(!named_out.contains("hidden_de"));
    assert!(!named_out.contains("hidden_oa"));
    let empty_named: String = openapi_schema_derive_macro(quote!(
        struct EmptyNamed {}
    ))
    .to_string();
    assert!(!empty_named.contains("properties"));
    assert!(!empty_named.contains("required"));
    let all_optional: String = openapi_schema_derive_macro(quote!(
        struct AllOptional {
            maybe: Option<u32>,
        }
    ))
    .to_string();
    assert!(all_optional.contains("properties"));
    assert!(!all_optional.contains("required"));
    let newtype_out: String = openapi_schema_derive_macro(quote!(
        #[doc = "User identifier"]
        struct UserId(u64);
    ))
    .to_string();
    assert!(newtype_out.contains("integer"));
    assert!(newtype_out.contains("minimum"));
    let tuple_out: String = openapi_schema_derive_macro(quote!(
        struct Coords(f64, f64);
    ))
    .to_string();
    assert!(tuple_out.contains("prefixItems"));
    let unit_struct_out: String = openapi_schema_derive_macro(quote!(
        struct EmptyPayload;
    ))
    .to_string();
    assert!(unit_struct_out.contains("object"));
    let unit_enum_out: String = openapi_schema_derive_macro(quote!(
        #[serde(rename_all = "snake_case")]
        enum UserRole {
            SuperAdmin,
            #[serde(rename = "member_user")]
            Member,
            #[openapi_schema(skip)]
            InternalOnly,
        }
    ))
    .to_string();
    assert!(unit_enum_out.contains("super_admin"));
    assert!(unit_enum_out.contains("member_user"));
    assert!(!unit_enum_out.contains("InternalOnly"));
    let data_enum_out: String = openapi_schema_derive_macro(quote!(
        enum ApiEvent {
            Ping,
            Text(String),
            Pair(u32, bool),
            Payload { id: u64, label: Option<String> },
        }
    ))
    .to_string();
    assert!(data_enum_out.contains("oneOf"));
    assert!(data_enum_out.contains("Ping"));
    assert!(data_enum_out.contains("Payload"));
    let union_err: String = openapi_schema_derive_macro(quote!(
        union BadUnion {
            a: u32,
        }
    ))
    .to_string();
    assert!(union_err.contains("compile_error"));
    let bad_input_err: String = openapi_schema_derive_macro(quote!(not a type)).to_string();
    assert!(bad_input_err.contains("compile_error"));
}
