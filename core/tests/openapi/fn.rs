use super::*;

inventory::submit! {
    OpenApiEndpointMeta::new("/items/{id:[0-9]+}/tags/{tag}", &["GET", " ", "get", "post"], "List items")
        .with_description(Some("Detailed \"line\"\n\r\t\x01desc\\end"))
        .with_operation_id(Some("list_items"))
        .with_tags(&["items", "public"])
        .with_parameters(&[
            OpenApiParamMeta::new("id", "PATH", false, Some("Item ID")),
            OpenApiParamMeta::new("tag", "path", true, None),
            OpenApiParamMeta::new("q", "query", false, Some("Filter")),
            OpenApiParamMeta::new("q", "query", true, Some("Filter required")),
            OpenApiParamMeta::new("opt", "query", false, None),
            OpenApiParamMeta::new("opt", "query", false, None),
        ])
        .with_responses(&[
            OpenApiResponseMeta::new(200, "OK", Some("application/json"))
                .with_schema(Some("{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}}}")),
            OpenApiResponseMeta::new(201, "Created", Some("application/json")),
            OpenApiResponseMeta::new(404, "Not Found", None),
        ])
        .with_request_body_content_type(Some("application/json"))
        .with_request_body_schema(Some("{\"type\":\"object\",\"required\":[\"name\"]}"))
        .with_deprecated(true)
}

inventory::submit! {
    OpenApiEndpointMeta::new("/items/{id:[0-9]+}/tags/{tag}", &["get"], "List items override")
        .with_parameters(&[
            OpenApiParamMeta::new("id", "path", true, Some("Overridden ID")),
        ])
}

inventory::submit! {
    OpenApiEndpointMeta::new("/minimal", &["delete"], "Minimal endpoint")
        .with_operation_id(Some("minimal_a"))
}

inventory::submit! {
    OpenApiEndpointMeta::new("/minimal", &["delete"], "Minimal endpoint duplicate")
        .with_operation_id(Some("minimal_b"))
        .with_request_body_content_type(Some("text/plain"))
}

#[test]
fn openapi_path_normalization_and_param_extraction() {
    assert_eq!(
        OpenApiEndpointMeta::normalize_openapi_path("/users/{id:[0-9]{1,3}}/posts/{slug}"),
        "/users/{id}/posts/{slug}"
    );
    assert_eq!(
        OpenApiEndpointMeta::normalize_openapi_path("/unclosed/{id/literal"),
        "/unclosed/{id/literal"
    );
    assert_eq!(
        OpenApiEndpointMeta::normalize_openapi_path("/double/{a:b:c}/plain"),
        "/double/{a}/plain"
    );
    assert_eq!(
        OpenApiEndpointMeta::normalize_openapi_path("/nested/{id:[a{b:c}]}/end"),
        "/nested/{id}/end"
    );
    let params: Vec<String> = OpenApiEndpointMeta::extract_openapi_path_params(
        "/a/{id}/b/{id}/c/{}/d/{name}/e/{unclosed",
    );
    assert_eq!(params, vec!["id".to_string(), "name".to_string()]);
}

#[test]
fn openapi_collect_and_render_json_covers_all_fields() {
    let endpoints: Vec<&'static OpenApiEndpointMeta> =
        OpenApiEndpointMeta::collect_openapi_endpoints();
    assert!(endpoints.len() >= 3);
    let rendered: String =
        OpenApiEndpointMeta::render_openapi_json("Test \"API\"\n\t\x08", "1.0\\r\r");
    assert!(rendered.contains("\"openapi\":\"3.1.0\""));
    assert!(rendered.contains("\"/items/{id}/tags/{tag}\""));
    assert!(rendered.contains("\"deprecated\":true"));
    assert!(rendered.contains("\"operationId\":\"list_items\""));
    assert!(rendered.contains("\"tags\":[\"items\",\"public\"]"));
    assert!(rendered.contains("\"application/json\""));
    assert!(rendered.contains("\"/minimal\""));
    assert!(rendered.contains("\"200\":{\"description\":\"OK\"}"));
    assert!(rendered.contains("\"schema\":{\"type\":\"object\",\"required\":[\"name\"]}"));
    assert!(rendered.contains(
        "\"schema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}}}"
    ));
    assert!(rendered.contains("\"201\":{\"description\":\"Created\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\"}}}}"));
    let param: OpenApiParamMeta = OpenApiParamMeta::new("k", "query", true, Some("d"));
    assert_eq!(param.get_name(), "k");
    assert_eq!(param.get_location(), "query");
    assert!(param.get_required());
    assert_eq!(param.try_get_description(), Some("d"));
    let resp: OpenApiResponseMeta =
        OpenApiResponseMeta::new(201, "Created", None).with_schema(Some("{\"type\":\"string\"}"));
    assert_eq!(resp.get_status(), 201);
    assert_eq!(resp.get_description(), "Created");
    assert_eq!(resp.try_get_content_type(), None);
    assert_eq!(resp.try_get_schema(), Some("{\"type\":\"string\"}"));
    let runtime_params: [OpenApiParamMeta; 1] = [param];
    let runtime_resps: [OpenApiResponseMeta; 1] = [resp];
    let meta: OpenApiEndpointMeta = OpenApiEndpointMeta::new("/rt", &["get"], "RT")
        .with_description(Some("desc"))
        .with_operation_id(Some("op"))
        .with_tags(&["t"])
        .with_parameters(&[])
        .with_responses(&[])
        .with_request_body_content_type(Some("text/plain"))
        .with_request_body_schema(Some("{\"type\":\"string\"}"))
        .with_deprecated(true);
    assert_eq!(meta.get_path(), "/rt");
    assert_eq!(meta.get_methods(), &["get"]);
    assert_eq!(meta.get_summary(), "RT");
    assert_eq!(meta.try_get_description(), Some("desc"));
    assert_eq!(meta.try_get_operation_id(), Some("op"));
    assert_eq!(meta.get_tags(), &["t"]);
    assert_eq!(meta.get_parameters(), &[]);
    assert_eq!(meta.get_responses(), &[]);
    assert_eq!(meta.try_get_request_body_content_type(), Some("text/plain"));
    assert_eq!(
        meta.try_get_request_body_schema(),
        Some("{\"type\":\"string\"}")
    );
    assert!(meta.get_deprecated());
    assert_eq!(runtime_params.len(), 1);
    assert_eq!(runtime_resps.len(), 1);
}
