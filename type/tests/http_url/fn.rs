use super::*;

#[test]
fn test_http_url_components_parse_http() {
    let result: Result<HttpUrlComponents, HttpUrlError> =
        HttpUrlComponents::parse("http://example.com/path?query=1#frag");
    assert!(result.is_ok());
    let components: HttpUrlComponents = result.unwrap();
    assert_eq!(components.protocol, "http");
    assert_eq!(components.host, Some("example.com".to_string()));
    assert_eq!(components.port, None);
    assert_eq!(components.path, Some("/path".to_string()));
    assert_eq!(components.query, Some("query=1".to_string()));
    assert_eq!(components.fragment, Some("frag".to_string()));
}

#[test]
fn test_http_url_components_parse_https_with_port() {
    let result: Result<HttpUrlComponents, HttpUrlError> =
        HttpUrlComponents::parse("https://example.com:8443/");
    assert!(result.is_ok());
    let components: HttpUrlComponents = result.unwrap();
    assert_eq!(components.protocol, "https");
    assert_eq!(components.host, Some("example.com".to_string()));
    assert_eq!(components.port, Some(8443));
    assert_eq!(components.path, Some("/".to_string()));
}

#[test]
fn test_http_url_components_default() {
    let components: HttpUrlComponents = HttpUrlComponents::default();
    assert_eq!(components.protocol, "");
    assert_eq!(components.host, None);
    assert_eq!(components.port, None);
    assert_eq!(components.path, None);
    assert_eq!(components.query, None);
    assert_eq!(components.fragment, None);
}

#[test]
fn test_http_url_components_clone() {
    let components: HttpUrlComponents = HttpUrlComponents {
        protocol: "https".to_string(),
        host: Some("example.com".to_string()),
        ..Default::default()
    };
    let cloned: HttpUrlComponents = components.clone();
    assert_eq!(cloned.protocol, "https");
    assert_eq!(cloned.host, Some("example.com".to_string()));
}

#[test]
fn test_http_url_components_eq() {
    let left: HttpUrlComponents = HttpUrlComponents {
        protocol: "http".to_string(),
        ..Default::default()
    };
    let right: HttpUrlComponents = HttpUrlComponents {
        protocol: "http".to_string(),
        ..Default::default()
    };
    assert_eq!(left, right);
}

#[test]
fn test_http_url_error_display_invalid_url() {
    let error: HttpUrlError = HttpUrlError::InvalidUrl;
    assert_eq!(format!("{error}"), "Invalid URL");
}

#[test]
fn test_http_url_error_display_unknown() {
    let error: HttpUrlError = HttpUrlError::Unknown;
    assert_eq!(format!("{error}"), "Unknown error");
}

#[test]
fn test_http_url_error_default() {
    let error: HttpUrlError = HttpUrlError::default();
    assert_eq!(error, HttpUrlError::Unknown);
}

#[test]
fn test_http_url_error_from_parse_error() {
    let parse_error: ParseError = "not a url".parse::<Url>().unwrap_err();
    let error: HttpUrlError = HttpUrlError::from(parse_error);
    assert_eq!(error, HttpUrlError::InvalidUrl);
}

#[test]
fn test_http_url_fast_path_and_fallback_full_branch_coverage() {
    let valid_cases: [&str; 25] = [
        "http://example.com",
        "http://example.com?q=1",
        "http://example.com#frag",
        "http://example.com:80/a",
        "https://example.com:443/a",
        "http://example.com:8080",
        "http://example.com:8080?q=1",
        "http://example.com:8080#frag",
        "http://example.com/a#frag",
        "http://example.com/a?q=1",
        "http://example.com/a?q=1#frag",
        "http://sub-domain.example.com/a-b/c",
        "ftp://example.com/a",
        "http://EXAMPLE.com/a",
        "http://127.0.0.1:8080/a",
        "http://xn--bcher-kva.example/a",
        "http://a.xn--bcher-kva/a",
        "http://example.com./a",
        "http://example.com:/a",
        "http://example.com/./a",
        "http://example.com/../a",
        "http://example.com/a b",
        "http://example.com/a?x y",
        "http://example.com/a#bad space",
        "http://user:pass@example.com/p?k=v#f",
    ];
    for raw in valid_cases {
        let parsed: HttpUrlComponents = HttpUrlComponents::parse(raw).unwrap();
        let reference: Url = Url::parse(raw).unwrap();
        assert_eq!(parsed.protocol, reference.scheme());
        assert_eq!(parsed.host.as_deref(), reference.host_str());
        assert_eq!(parsed.port, reference.port());
        assert_eq!(parsed.path.as_deref(), Some(reference.path()));
        assert_eq!(parsed.query.as_deref(), reference.query());
        assert_eq!(parsed.fragment.as_deref(), reference.fragment());
    }
    let invalid_cases: [&str; 13] = [
        "not a url",
        "http:///a",
        "http://.a.com/a",
        "http://a..b.com/a",
        "http://a-.b.com/a",
        "http://-a.com/a",
        "http://a.-b.com/a",
        "http://a-/a",
        "http://a.123/path",
        "http://example.com:80a/a",
        "http://example.com:70000/a",
        "http://ex_ample.com/a",
        "http://[invalid",
    ];
    for raw in invalid_cases {
        let parsed: Result<HttpUrlComponents, HttpUrlError> = HttpUrlComponents::parse(raw);
        let reference: Result<Url, ParseError> = Url::parse(raw);
        assert_eq!(parsed.is_ok(), reference.is_ok());
    }
    let long_url: &str = "https://example.com/api/v1/items?alpha=0123456789abcdef&beta=fedcba9876543210#section_0123456789abcdef";
    let parsed_long: HttpUrlComponents = HttpUrlComponents::parse(long_url).unwrap();
    assert_eq!(
        parsed_long.query.as_deref(),
        Some("alpha=0123456789abcdef&beta=fedcba9876543210")
    );
    assert_eq!(
        parsed_long.fragment.as_deref(),
        Some("section_0123456789abcdef")
    );
    let long_bad_query: &str =
        "https://example.com/api?alpha=0123456789abcdef<bad>0123456789abcdef";
    let parsed_bad: HttpUrlComponents = HttpUrlComponents::parse(long_bad_query).unwrap();
    let ref_bad: Url = Url::parse(long_bad_query).unwrap();
    assert_eq!(parsed_bad.query.as_deref(), ref_bad.query());
    let long_space_query: &str = "https://example.com/api?alpha=0123456789abcdef spaced_0123456789";
    let parsed_space: HttpUrlComponents = HttpUrlComponents::parse(long_space_query).unwrap();
    let ref_space: Url = Url::parse(long_space_query).unwrap();
    assert_eq!(parsed_space.query.as_deref(), ref_space.query());

    let long_clean_path: &str =
        "https://example.com/api/v2/organizations/org_1234567890/deployments";
    let parsed_path: HttpUrlComponents = HttpUrlComponents::parse(long_clean_path).unwrap();
    assert_eq!(
        parsed_path.path.as_deref(),
        Some("/api/v2/organizations/org_1234567890/deployments")
    );
    let long_dot_path: &str = "https://example.com/api/v2/organizations/file.json?k=1";
    let parsed_dot: HttpUrlComponents = HttpUrlComponents::parse(long_dot_path).unwrap();
    assert_eq!(
        parsed_dot.path.as_deref(),
        Some("/api/v2/organizations/file.json")
    );
}
