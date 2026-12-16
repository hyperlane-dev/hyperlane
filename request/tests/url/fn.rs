use super::*;

#[test]
fn test_url_components_parse_full_url() {
    let components: HttpUrlComponents =
        HttpUrlComponents::parse("https://host.test:8443/a/b?x=1&y=2#frag").unwrap_or_default();
    assert_eq!(components.get_protocol(), "https");
    assert_eq!(components.get_host(), Some("host.test".to_string()));
    assert_eq!(components.get_port(), Some(8443u16));
    assert_eq!(components.get_path(), Some("/a/b".to_string()));
    assert_eq!(components.get_query(), Some("x=1&y=2".to_string()));
    assert_eq!(components.get_fragment(), Some("frag".to_string()));
}

#[test]
fn test_url_components_parse_bare_host_uses_root_path() {
    let components: HttpUrlComponents =
        HttpUrlComponents::parse("http://host.test").unwrap_or_default();
    assert_eq!(components.get_protocol(), "http");
    assert_eq!(components.get_host(), Some("host.test".to_string()));
    assert_eq!(components.get_port(), None);
    assert_eq!(components.get_path(), Some("/".to_string()));
    assert_eq!(components.get_query(), None);
    assert_eq!(components.get_fragment(), None);
}

#[test]
fn test_url_components_parse_keeps_empty_query() {
    let components: HttpUrlComponents =
        HttpUrlComponents::parse("http://host.test/p?").unwrap_or_default();
    assert_eq!(components.get_query(), Some(String::new()));
    assert_eq!(components.get_path(), Some("/p".to_string()));
}

#[test]
fn test_url_components_parse_rejects_relative_url() {
    assert!(HttpUrlComponents::parse("not a url").is_err());
    assert!(HttpUrlComponents::parse("").is_err());
}

#[test]
fn test_url_components_default_is_all_empty() {
    let components: HttpUrlComponents = HttpUrlComponents::default();
    assert_eq!(components.get_protocol(), "");
    assert_eq!(components.get_host(), None);
    assert_eq!(components.get_port(), None);
    assert_eq!(components.get_path(), None);
    assert_eq!(components.get_query(), None);
    assert_eq!(components.get_fragment(), None);
}

#[test]
fn test_url_components_equality_and_clone() {
    let first: HttpUrlComponents = HttpUrlComponents::parse("http://a.test/x").unwrap_or_default();
    let second: HttpUrlComponents = first.clone();
    assert_eq!(first, second);
    let other: HttpUrlComponents = HttpUrlComponents::parse("http://a.test/y").unwrap_or_default();
    assert_ne!(first, other);
}

#[test]
fn test_url_parse_error_display_message() {
    let message: String = match HttpUrlComponents::parse("not a url") {
        Ok(parsed) => format!("ok:{parsed:?}"),
        Err(error) => format!("{error}"),
    };
    assert_eq!(message, "Invalid URL");
}

#[test]
fn test_request_headers_alias_is_single_valued_map() {
    let mut headers: HashMapXxHash3_64<String, String> =
        HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(headers.is_empty());
    headers.insert("accept".to_string(), "*/*".to_string());
    assert_eq!(headers.len(), 1usize);
    assert_eq!(headers.get("accept").map(String::as_str), Some("*/*"));
}

#[test]
fn test_request_result_alias_carries_request_error() {
    let result: Result<HttpResponse, RequestError> = Err(RequestError::Request("boom".to_string()));
    assert!(result.is_err());
    let ok: Result<HttpResponse, RequestError> = Ok(HttpResponse::default());
    assert!(ok.is_ok());
}

#[test]
fn test_request_error_display_matches_debug() {
    let error: RequestError = RequestError::Request("boom".to_string());
    let displayed: String = format!("{error}");
    let debugged: String = format!("{error:?}");
    assert!(displayed.contains("Request"));
    assert_eq!(displayed, debugged);
}

#[test]
fn test_request_error_clone_and_equality() {
    let error: RequestError = RequestError::Request("boom".to_string());
    let cloned: RequestError = error.clone();
    assert_eq!(cloned, error);
    assert_ne!(cloned, RequestError::Request("other".to_string()));
}

#[test]
fn test_header_name_constants() {
    assert_eq!(ACCEPT, "accept");
    assert_eq!(HOST, "host");
    assert_eq!(LOCATION, "location");
    assert_eq!(CONTENT_LENGTH, "content-length");
    assert_eq!(CONTENT_TYPE, "content-type");
    assert_eq!(USER_AGENT, "user-agent");
    assert_eq!(ACCEPT_ANY, "*/*");
    assert_eq!(HTTPS_LOWERCASE, "https");
    assert_eq!(QUERY, "?");
}

#[test]
fn test_byte_constants() {
    assert_eq!(SPACE_U8, b' ');
    assert_eq!(TAB_U8, b'\t');
    assert_eq!(COLON_U8, b':');
    assert_eq!(BR_BYTES, b"\n");
    assert_eq!(HTTP_BR_BYTES, b"\r\n");
}

#[test]
fn test_parse_url_fast_ipv4_edge_cases() {
    assert!(parse_url_fast("http://127.0.0.1:8080/ok").is_some());
    assert!(parse_url_fast("http://0.0.0.0/zero").is_some());
    assert!(parse_url_fast("http://01.2.3.4/leading-zero").is_none());
    assert!(parse_url_fast("http://999.1.1.1/overflow").is_none());
    assert!(parse_url_fast("http://1000.1.1.1/four-digits").is_none());
    assert!(parse_url_fast("http://1.2.3/short").is_none());
    assert!(parse_url_fast("http://1.2.3.4.5/long").is_none());
}
