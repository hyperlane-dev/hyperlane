use super::*;

#[test]
fn request_config_from_json() {
    let request_config_json: &'static str = r#"
    {
        "buffer_size": 8192,
        "max_path_size": 8192,
        "max_header_count": 100,
        "max_header_key_size": 8192,
        "max_header_value_size": 8192,
        "max_body_size": 2097152,
        "read_timeout_ms": 6000
    }
    "#;
    let request_config: RequestConfig = RequestConfig::from_json(request_config_json).unwrap();
    let mut new_request_config: RequestConfig = RequestConfig::default();
    new_request_config
        .set_buffer_size(8192)
        .set_max_path_size(8192)
        .set_max_header_count(100)
        .set_max_header_key_size(8192)
        .set_max_header_value_size(8192)
        .set_max_body_size(2097152)
        .set_read_timeout_ms(6000);
    assert_eq!(request_config, new_request_config);
}

#[test]
fn request_config_security_levels() {
    let default_config: RequestConfig = RequestConfig::default();
    let low_config: RequestConfig = RequestConfig::low_security();
    let high_config: RequestConfig = RequestConfig::high_security();
    assert!(low_config.get_max_body_size() > default_config.get_max_body_size());
    assert!(high_config.get_max_body_size() < default_config.get_max_body_size());
    assert!(low_config.get_read_timeout_ms() > default_config.get_read_timeout_ms());
    assert!(high_config.get_read_timeout_ms() < default_config.get_read_timeout_ms());
}

#[test]
fn request_default() {
    let request: Request = Request::default();
    assert!(request.get_method().is_unknown());
    assert!(request.get_host().is_empty());
    assert!(request.get_path().is_empty());
    assert!(request.get_querys().is_empty());
    assert!(request.get_headers().is_empty());
    assert!(request.get_body().is_empty());
}

#[test]
fn request_query_operations() {
    let mut request: Request = Request::default();
    let mut first: VecDeque<String> = VecDeque::new();
    first.push_back("value1".to_string());
    request.get_mut_querys().insert("key1".to_string(), first);
    let mut second: VecDeque<String> = VecDeque::new();
    second.push_back("value2".to_string());
    request.get_mut_querys().insert("key2".to_string(), second);
    assert_eq!(
        request.try_get_query_front("key1"),
        Some("value1".to_string())
    );
    assert_eq!(
        request.try_get_query_front("key2"),
        Some("value2".to_string())
    );
    assert_eq!(request.try_get_query_front("key3"), None);
    assert_eq!(request.get_query_front("key1"), "value1".to_string());
}

#[test]
fn request_query_keeps_every_value_of_a_repeated_key() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("a".to_string());
    values.push_back("b".to_string());
    values.push_back("c".to_string());
    request.get_mut_querys().insert("tag".to_string(), values);
    let all: VecDeque<String> = request.get_query("tag");
    assert_eq!(all.len(), 3);
    assert_eq!(request.try_get_query_size("tag"), Some(3));
    assert_eq!(request.try_get_query_front("tag"), Some("a".to_string()));
    assert_eq!(request.try_get_query_back("tag"), Some("c".to_string()));
    assert!(request.has_query("tag"));
    assert!(!request.has_query("missing"));
    assert_eq!(request.get_querys_size(), 1);
}

#[test]
fn request_header_lookup_is_case_insensitive() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("text/plain".to_string());
    request
        .get_mut_headers()
        .insert("content-type".to_string(), values);
    assert_eq!(
        request.try_get_header("Content-Type"),
        request.try_get_header("content-type")
    );
    assert!(request.has_header("Content-Type"));
    assert_eq!(
        request.try_get_header_front("CONTENT-TYPE"),
        Some("text/plain".to_string())
    );
    assert_eq!(request.try_get_header_size("Content-Type"), Some(1));
}

#[test]
fn request_header_operations() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("value1".to_string());
    values.push_back("value2".to_string());
    request.headers.insert("content-type".to_string(), values);
    assert!(request.has_header("content-type"));
    assert!(!request.has_header("authorization"));
    assert_eq!(request.get_header_size("content-type"), 2);
    assert_eq!(
        request.try_get_header_front("content-type"),
        Some("value1".to_string())
    );
    assert_eq!(
        request.try_get_header_back("content-type"),
        Some("value2".to_string())
    );
    assert_eq!(request.get_headers_size(), 1);
    assert_eq!(request.get_headers_values_size(), 2);
}

#[test]
fn request_has_header_value() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("application/json".to_string());
    values.push_back("text/html".to_string());
    request.headers.insert("accept".to_string(), values);
    assert!(request.has_header_value("accept", "application/json"));
    assert!(request.has_header_value("accept", "text/html"));
    assert!(!request.has_header_value("accept", "text/xml"));
    assert!(!request.has_header_value("content-type", "application/json"));
}

#[test]
fn request_body_operations() {
    let request: Request = Request {
        body: b"hello world".to_vec(),
        ..Default::default()
    };
    assert_eq!(request.get_body(), b"hello world");
    assert_eq!(request.get_body_string(), "hello world");
}

#[test]
fn request_body_string_utf8() {
    let body: Vec<u8> = "你好世界".as_bytes().to_vec();
    let request: Request = Request {
        body: body.clone(),
        ..Default::default()
    };
    assert_eq!(request.get_body_string(), "你好世界");
}

#[test]
fn request_body_json() {
    let json: &'static str = r#"{"name":"test","value":123}"#;
    let request: Request = Request {
        body: json.as_bytes().to_vec(),
        ..Default::default()
    };
    #[derive(Debug, Deserialize, PartialEq)]
    struct TestData {
        name: String,
        value: i32,
    }
    let result: TestData = request.try_get_body_json().unwrap();
    assert_eq!(result.name, "test");
    assert_eq!(result.value, 123);
}

#[test]
fn request_method_checks() {
    let request: Request = Request {
        method: Method::Get,
        ..Default::default()
    };
    assert!(request.get_method().is_get());
    assert!(!request.get_method().is_post());
    assert!(!request.get_method().is_put());
    assert!(!request.get_method().is_delete());
    assert!(!request.get_method().is_patch());
    assert!(!request.get_method().is_head());
    assert!(!request.get_method().is_options());
    assert!(!request.get_method().is_connect());
    assert!(!request.get_method().is_trace());
    assert!(!request.get_method().is_unknown());
}

#[test]
fn request_version_checks() {
    let request: Request = Request {
        version: HttpVersion::Http1_1,
        ..Default::default()
    };
    assert!(request.get_version().is_http1_1());
    assert!(request.get_version().is_http1_1_or_higher());
    assert!(request.get_version().is_http());
    assert!(!request.get_version().is_http0_9());
    assert!(!request.get_version().is_http1_0());
    assert!(!request.get_version().is_http2());
    assert!(!request.get_version().is_http3());
    assert!(!request.get_version().is_unknown());
}

#[test]
fn request_upgrade_type_checks() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("websocket".to_string());
    request.headers.insert("upgrade".to_string(), values);
    assert!(request.is_ws_upgrade_type());
    assert!(!request.is_h2c_upgrade_type());
    assert!(!request.is_tls_upgrade_type());
    assert!(!request.is_unknown_upgrade_type());
}

#[test]
fn request_keep_alive_checks() {
    let mut request: Request = Request {
        version: HttpVersion::Http1_1,
        ..Default::default()
    };
    assert!(request.is_enable_keep_alive());
    assert!(!request.is_disable_keep_alive());
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("close".to_string());
    request.headers.insert("connection".to_string(), values);
    assert!(!request.is_enable_keep_alive());
    assert!(request.is_disable_keep_alive());
}

#[test]
fn request_error_http_status() {
    let error: RequestError = RequestError::RequestTooLong(HttpStatus::BadRequest);
    assert_eq!(error.get_http_status(), HttpStatus::BadRequest);
    assert_eq!(error.get_http_status_code(), 400);
    let error: RequestError = RequestError::ReadTimeout(HttpStatus::RequestTimeout);
    assert_eq!(error.get_http_status(), HttpStatus::RequestTimeout);
    assert_eq!(error.get_http_status_code(), 408);
}

#[test]
fn request_error_default() {
    let error: RequestError = RequestError::default();
    assert_eq!(error.get_http_status(), HttpStatus::InternalServerError);
}

#[test]
fn request_error_from_io_error() {
    let io_error: io::Error = io::Error::new(ErrorKind::ConnectionReset, "reset");
    let request_error: RequestError = RequestError::from(io_error);
    assert!(matches!(request_error, RequestError::ClientDisconnected(_)));
    let io_error: io::Error = io::Error::other("other");
    let request_error: RequestError = RequestError::from(io_error);
    assert!(matches!(request_error, RequestError::ReadConnection(_)));
}

#[tokio::test]
async fn request_error_from_elapsed() {
    let elapsed: Elapsed = timeout(Duration::from_millis(0), async {
        sleep(Duration::from_secs(10)).await;
    })
    .await
    .unwrap_err();
    let request_error: RequestError = RequestError::from(elapsed);
    assert!(matches!(request_error, RequestError::ReadTimeout(_)));
}

#[test]
fn request_error_from_parse_int_error() {
    let parse_error: ParseIntError = "abc".parse::<usize>().unwrap_err();
    let request_error: RequestError = RequestError::from(parse_error);
    assert!(matches!(
        request_error,
        RequestError::InvalidContentLength(_)
    ));
}

#[test]
fn request_config_default() {
    let config: RequestConfig = RequestConfig::default();
    assert!(config.get_buffer_size() > 0);
    assert!(config.get_max_body_size() > 0);
    assert!(config.get_read_timeout_ms() > 0);
}

#[test]
fn request_config_security_presets() {
    let low: RequestConfig = RequestConfig::low_security();
    let high: RequestConfig = RequestConfig::high_security();
    let default: RequestConfig = RequestConfig::default();
    assert!(low.get_max_body_size() > default.get_max_body_size());
    assert!(high.get_max_body_size() < default.get_max_body_size());
}

#[test]
fn request_cookie_operations() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("session_id=abc123; user_id=xyz789".to_string());
    request.headers.insert("cookie".to_string(), values);
    let cookies: HashMapXxHash3_64<String, String> = request.get_cookies();
    assert_eq!(cookies.len(), 2);
    assert_eq!(cookies.get("session_id"), Some(&"abc123".to_string()));
    assert_eq!(cookies.get("user_id"), Some(&"xyz789".to_string()));
}

#[test]
fn request_try_get_cookies() {
    let request: Request = Request::default();
    assert!(request.try_get_cookies().is_none());
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("theme=dark".to_string());
    request.headers.insert("cookie".to_string(), values);
    let cookies_opt: Option<HashMapXxHash3_64<String, String>> = request.try_get_cookies();
    assert!(cookies_opt.is_some());
    let cookies: HashMapXxHash3_64<String, String> = cookies_opt.unwrap();
    assert_eq!(cookies.get("theme"), Some(&"dark".to_string()));
}

#[test]
fn request_try_get_cookie() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("token=secret123; lang=en".to_string());
    request.headers.insert("cookie".to_string(), values);
    assert_eq!(
        request.try_get_cookie("token"),
        Some("secret123".to_string())
    );
    assert_eq!(request.try_get_cookie("lang"), Some("en".to_string()));
    assert_eq!(request.try_get_cookie("not_exist"), None);
}

#[test]
fn request_get_cookie() {
    let mut request: Request = Request::default();
    let mut values: VecDeque<String> = VecDeque::new();
    values.push_back("session=value123".to_string());
    request.headers.insert("cookie".to_string(), values);
    assert_eq!(request.get_cookie("session"), "value123".to_string());
}

#[test]
#[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
fn request_get_cookie_panic() {
    let request: Request = Request::default();
    let _: String = request.get_cookie("not_exist");
}

#[test]
#[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
fn request_get_cookies_panic() {
    let request: Request = Request::default();
    let _: HashMapXxHash3_64<String, String> = request.get_cookies();
}

fn request_with_if_none_match(values: &[&str]) -> Request {
    let mut request: Request = Request::default();
    let headers: VecDeque<String> = values
        .iter()
        .map(|value: &&str| (*value).to_owned())
        .collect();
    request
        .get_mut_headers()
        .insert("if-none-match".to_owned(), headers);
    request
}

#[test]
fn request_if_none_match_requires_a_header_and_nonempty_tag_list() {
    let request: Request = Request::default();
    assert!(!request.matches_if_none_match("\"v1\""));
    for values in [&[][..], &[""][..], &[" \t,"][..], &[",,", "\t"][..]] {
        let request: Request = request_with_if_none_match(values);
        assert!(!request.matches_if_none_match("\"v1\""), "{values:?}");
    }
}

#[test]
fn request_if_none_match_uses_case_sensitive_weak_comparison() {
    for (header, current, expected) in [
        ("\"v1\"", "\"v1\"", true),
        ("\"v1\"", "\"v2\"", false),
        ("\"V1\"", "\"v1\"", false),
        ("W/\"v1\"", "\"v1\"", true),
        ("\"v1\"", "W/\"v1\"", true),
        ("W/\"v1\"", "W/\"v1\"", true),
        ("\"\"", "\"\"", true),
        ("W/\"\"", "\"\"", true),
        ("\"\"", "W/\"\"", true),
        ("\"a,b\"", "W/\"a,b\"", true),
        ("\"a,b\"", "\"a\"", false),
        ("\"a\\b\"", "W/\"a\\b\"", true),
        ("\"é\"", "W/\"é\"", true),
        ("\"*\"", "\"v1\"", false),
        ("\"*\"", "\"*\"", true),
    ] {
        let request: Request = request_with_if_none_match(&[header]);
        assert_eq!(
            request.matches_if_none_match(current),
            expected,
            "{header:?} {current:?}"
        );
    }
}

#[test]
fn request_if_none_match_combines_repeated_fields_and_preserves_quoted_commas() {
    for values in [
        &["\"old\", W/\"v1\", \"next\""][..],
        &["\"old\"", "W/\"v1\"", "\"next\""][..],
        &[" \t\"old\"\t,\t W/\"v1\" \t"][..],
        &[",, \t\"old\",,", "", "\t, W/\"v1\", ,"][..],
        &["\"before,after\", W/\"v1\""][..],
        &["\"old\",", ", \"v1\",", "\t"][..],
    ] {
        let request: Request = request_with_if_none_match(values);
        assert!(request.matches_if_none_match("\"v1\""), "{values:?}");
        assert!(!request.matches_if_none_match("\"missing\""), "{values:?}");
    }
}

#[test]
fn request_if_none_match_wildcard_requires_a_standalone_complete_field() {
    for header in ["*", " \t*\t "] {
        let request: Request = request_with_if_none_match(&[header]);
        assert!(request.matches_if_none_match("\"v1\""));
        assert!(request.matches_if_none_match("W/\"\""));
    }
    for values in [
        &["*, \"v1\""][..],
        &["\"v1\", *"][..],
        &["*", "\"v1\""][..],
        &["\"v1\"", "*"][..],
        &["*", "*"][..],
        &["*,*"][..],
        &["*,"][..],
        &[",*"][..],
        &["*", ""][..],
        &["", "*"][..],
        &["**"][..],
        &["W/*"][..],
    ] {
        let request: Request = request_with_if_none_match(values);
        assert!(!request.matches_if_none_match("\"v1\""), "{values:?}");
    }
}

#[test]
fn request_if_none_match_rejects_malformed_tags_and_bad_matching_suffixes() {
    for header in [
        "v1",
        "w/\"v1\"",
        "W/ \"v1\"",
        "\"v1",
        "\"v1\"junk",
        "\"v1\" \"v2\"",
        "\"v1\", junk",
        "\"v1\", \"unfinished",
        "\"v1\", w/\"v2\"",
        "\"v1\", W/ \"v2\"",
        "\"v1\", \"bad space\"",
        "\"v1\", \"bad\tvalue\"",
        "\"v1\", \"bad\rvalue\"",
        "\"v1\", \"bad\nvalue\"",
        "\"v1\", \"bad\0value\"",
        "\"v1\", \"bad\u{7f}value\"",
        "\"v1\"\r",
        "\n\"v1\"",
        "\"v1\"\u{a0}",
        "\"v1\", \"escaped\\\"quote\"",
    ] {
        let request: Request = request_with_if_none_match(&[header]);
        assert!(!request.matches_if_none_match("\"v1\""), "{header:?}");
    }
    for values in [
        &["\"v1\"", "junk"][..],
        &["\"v1\"", "\"unfinished"][..],
        &["junk", "\"v1\""][..],
        &["\"v", "1\""][..],
    ] {
        let request: Request = request_with_if_none_match(values);
        assert!(!request.matches_if_none_match("\"v1\""), "{values:?}");
    }
}

#[test]
fn request_if_none_match_validates_current_entity_tag_even_with_a_wildcard() {
    for current in [
        "",
        "*",
        "v1",
        "w/\"v1\"",
        "W/ \"v1\"",
        "\"v1",
        "\"v1\"junk",
        "\"v1\", \"v2\"",
        " \"v1\"",
        "\"v1\"\t",
        "\"bad space\"",
        "\"bad\tvalue\"",
        "\"bad\0value\"",
        "\"bad\rvalue\"",
        "\"bad\nvalue\"",
        "\"bad\u{7f}value\"",
    ] {
        for header in ["*", "\"v1\""] {
            let request: Request = request_with_if_none_match(&[header]);
            assert!(
                !request.matches_if_none_match(current),
                "{header:?} {current:?}"
            );
        }
    }
}

#[test]
fn request_if_none_match_validates_every_ascii_opaque_byte() {
    for byte in 0u8..=127 {
        let tag: String = format!("\"{}\"", char::from(byte));
        let expected: bool = byte == 0x21 || (0x23..=0x7e).contains(&byte);
        let request: Request = request_with_if_none_match(&[&tag]);
        assert_eq!(request.matches_if_none_match(&tag), expected, "{byte}");
        let wildcard: Request = request_with_if_none_match(&["*"]);
        assert_eq!(wildcard.matches_if_none_match(&tag), expected, "{byte}");
    }
}

#[test]
fn request_if_none_match_is_explicit_and_independent_of_request_method() {
    for method in [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Delete,
    ] {
        let mut request: Request = request_with_if_none_match(&["\"v1\""]);
        request.set_method(method.clone());
        assert!(request.matches_if_none_match("\"v1\""));
        assert_eq!(request.get_method(), &method);
        assert_eq!(request.get_header_front("if-none-match"), "\"v1\"");
        assert!(request.get_body().is_empty());
    }
}

#[test]
fn request_if_none_match_handles_long_lists_tags_and_invalid_tails() {
    let opaque: String = "x".repeat(1024 * 1024);
    let current: String = format!("\"{opaque}\"");
    let header: String = format!("W/{current}");
    let request: Request = request_with_if_none_match(&[&header]);
    assert!(request.matches_if_none_match(&current));
    let header: String = format!("{}{current},", ", \t\"other\", ".repeat(20_000));
    let request: Request = request_with_if_none_match(&[&header]);
    assert!(request.matches_if_none_match(&current));
    let malformed: String = format!("{header}W/\"unfinished");
    let request: Request = request_with_if_none_match(&[&malformed]);
    assert!(!request.matches_if_none_match(&current));
    let empties: String = ", \t".repeat(100_000);
    let request: Request = request_with_if_none_match(&[&empties]);
    assert!(!request.matches_if_none_match(&current));
}

#[test]
fn request_error_all_variants_and_from_conversions() {
    let aborted: RequestError = RequestError::from(io::Error::from(ErrorKind::ConnectionAborted));
    assert!(matches!(aborted, RequestError::ClientDisconnected(_)));
    let from_resp: RequestError = RequestError::from(ResponseError::Unknown);
    assert!(matches!(from_resp, RequestError::WriteTimeout(_)));
    let errors: [RequestError; 51] = [
        RequestError::HttpRead(HttpStatus::BadRequest),
        RequestError::GetTcpStream(HttpStatus::BadRequest),
        RequestError::GetTlsStream(HttpStatus::BadRequest),
        RequestError::ReadConnection(HttpStatus::BadRequest),
        RequestError::RequestAborted(HttpStatus::BadRequest),
        RequestError::TlsStreamConnect(HttpStatus::BadRequest),
        RequestError::NeedOpenRedirect(HttpStatus::BadRequest),
        RequestError::MaxRedirectTimes(HttpStatus::BadRequest),
        RequestError::MethodsNotSupport(HttpStatus::MethodNotAllowed),
        RequestError::RedirectInvalidUrl(HttpStatus::BadRequest),
        RequestError::ClientDisconnected(HttpStatus::BadRequest),
        RequestError::RedirectUrlDeadLoop(HttpStatus::BadRequest),
        RequestError::ClientClosedConnection(HttpStatus::BadRequest),
        RequestError::ServerClosedConnection(HttpStatus::BadRequest),
        RequestError::IncompleteWebSocketFrame(HttpStatus::BadRequest),
        RequestError::RequestTooLong(HttpStatus::URITooLong),
        RequestError::PathTooLong(HttpStatus::URITooLong),
        RequestError::QueryTooLong(HttpStatus::URITooLong),
        RequestError::HeaderLineTooLong(HttpStatus::RequestHeaderFieldsTooLarge),
        RequestError::TooManyHeaders(HttpStatus::RequestHeaderFieldsTooLarge),
        RequestError::HeaderKeyTooLong(HttpStatus::RequestHeaderFieldsTooLarge),
        RequestError::HeaderValueTooLong(HttpStatus::RequestHeaderFieldsTooLarge),
        RequestError::ContentLengthTooLarge(HttpStatus::PayloadTooLarge),
        RequestError::InvalidContentLength(HttpStatus::BadRequest),
        RequestError::InvalidUrlScheme(HttpStatus::BadRequest),
        RequestError::InvalidUrlHost(HttpStatus::BadRequest),
        RequestError::InvalidUrlPort(HttpStatus::BadRequest),
        RequestError::InvalidUrlPath(HttpStatus::BadRequest),
        RequestError::InvalidUrlQuery(HttpStatus::BadRequest),
        RequestError::InvalidUrlFragment(HttpStatus::BadRequest),
        RequestError::ReadTimeout(HttpStatus::RequestTimeout),
        RequestError::WriteTimeout(HttpStatus::InternalServerError),
        RequestError::TcpConnectionFailed(HttpStatus::BadGateway),
        RequestError::TlsHandshakeFailed(HttpStatus::BadGateway),
        RequestError::TlsCertificateInvalid(HttpStatus::BadGateway),
        RequestError::WebSocketFrameTooLarge(HttpStatus::PayloadTooLarge),
        RequestError::WebSocketOpcodeUnsupported(HttpStatus::NotImplemented),
        RequestError::WebSocketMaskMissing(HttpStatus::BadRequest),
        RequestError::WebSocketPayloadCorrupted(HttpStatus::BadRequest),
        RequestError::WebSocketInvalidUtf8(HttpStatus::BadRequest),
        RequestError::WebSocketInvalidCloseCode(HttpStatus::BadRequest),
        RequestError::WebSocketInvalidExtension(HttpStatus::BadRequest),
        RequestError::HttpRequestPartsInsufficient(HttpStatus::BadRequest),
        RequestError::TcpStreamConnect(HttpStatus::BadGateway),
        RequestError::TlsConnectorBuild(HttpStatus::InternalServerError),
        RequestError::InvalidUrl(HttpStatus::BadRequest),
        RequestError::ConfigReadError(HttpStatus::InternalServerError),
        RequestError::TcpStreamConnectString(HttpStatus::BadGateway),
        RequestError::TlsConnectorBuildString(HttpStatus::InternalServerError),
        RequestError::Request("bad".to_string()),
        RequestError::Unknown(HttpStatus::InternalServerError),
    ];
    for err in errors {
        assert!(err.get_http_status_code() >= 400);
    }
}

#[tokio::test]
async fn request_fn_helpers_host_transfer_encoding_and_bounded_line() {
    assert!(is_valid_http_host(""));
    assert!(is_valid_http_host("[::ffff:127.0.0.1]"));
    assert!(is_valid_http_host("[::1]:8080"));
    assert!(is_valid_http_host("example.com:8080"));
    assert!(!is_valid_http_host("[::1"));
    assert!(!is_valid_http_host("[]"));
    assert!(!is_valid_http_host("[::g]"));
    assert!(!is_valid_http_host("[::1]extra"));
    assert!(!is_valid_http_host(":8080"));
    assert!(!is_valid_http_host("bad host"));
    assert!(!is_valid_http_host("example.com:"));
    assert!(!is_valid_http_host("example.com:80a"));
    assert!(!is_valid_http_host("example.com:70000"));
    let mut out: String = String::new();
    let mut non_ascii_ok: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new("GET /café HTTP/1.1\r\n".as_bytes()));
    let n: usize = read_http_line_bounded(
        &mut non_ascii_ok,
        &mut out,
        128,
        RequestError::RequestTooLong(HttpStatus::URITooLong),
    )
    .await
    .unwrap();
    assert!(n > 0);
    let mut non_ascii_bad: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new(b"GET /\xFF HTTP/1.1\r\n".as_slice()));
    assert!(
        read_http_line_bounded(
            &mut non_ascii_bad,
            &mut out,
            128,
            RequestError::RequestTooLong(HttpStatus::URITooLong),
        )
        .await
        .is_err()
    );
    let mut overflow_fast: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new(b"abcdefgh\r\n".as_slice()));
    assert!(
        read_http_line_bounded(
            &mut overflow_fast,
            &mut out,
            5,
            RequestError::RequestTooLong(HttpStatus::URITooLong),
        )
        .await
        .is_err()
    );
    let mut overflow_slow: BufReader<Cursor<&[u8]>> =
        BufReader::with_capacity(4, Cursor::new(b"abcdefghij\r\n".as_slice()));
    assert!(
        read_http_line_bounded(
            &mut overflow_slow,
            &mut out,
            6,
            RequestError::RequestTooLong(HttpStatus::URITooLong),
        )
        .await
        .is_err()
    );
    let mut req: Request = Request::default();
    let mut line_buf: String = String::new();
    let te_cases: [(&[u8], bool); 3] = [
        (
            b"POST / HTTP/1.1\r\nHost: ex\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            false,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: ex\r\nTransfer-Encoding: x-gzip, chunked\r\n\r\n",
            false,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: ex\r\nTransfer-Encoding: bad@enc, chunked\r\n\r\n",
            false,
        ),
    ];
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    for (wire, _) in te_cases {
        req.reset();
        assert!(
            req.parse_http_head_from_slice(
                wire,
                &RequestConfig::default(),
                &mut line_buf,
                &mut local_pool,
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn request_parsing_methods_queries_headers_and_accessors() {
    let methods: [&str; 9] = [
        "GET /a?k=1&k=2?x#f#g HTTP/1.1\r\n",
        "POST /b#f?q HTTP/1.1\r\n",
        "PUT /p HTTP/1.1\r\n",
        "DELETE /p HTTP/1.1\r\n",
        "HEAD /p HTTP/1.1\r\n",
        "OPTIONS /p HTTP/1.1\r\n",
        "PATCH /p HTTP/1.1\r\n",
        "CONNECT /p HTTP/1.1\r\n",
        "TRACE /p HTTP/1.1\r\n",
    ];
    for line in methods {
        assert!(Request::get_http_first_line(line).is_ok());
    }
    assert!(Request::get_http_first_line("GETX /p HTTP/1.1\r\n").is_ok());
    assert!(Request::get_http_first_line("POSTX /p HTTP/1.1\r\n").is_ok());
    for bad in [
        " /p HTTP/1.1\r\n",
        "BAD@M /p HTTP/1.1\r\n",
        "GET /\x01 HTTP/1.1\r\n",
        "GET /\x7f HTTP/1.1\r\n",
        "GET  HTTP/1.1\r\n",
    ] {
        assert!(Request::get_http_first_line(bad).is_err());
    }
    assert_eq!(
        Request::find_path_separators("/a?b=1?c=2#frag"),
        (Some(2), Some(10))
    );
    assert_eq!(Request::get_http_query("/a?b=1", Some(2), None), "b=1");
    assert_eq!(Request::get_http_query("/a#f?b=1", Some(4), Some(2)), "");
    assert_eq!(Request::get_http_query("/a?b=1#f", Some(2), Some(6)), "b=1");
    assert_eq!(Request::get_http_path("/a?b=1#f", Some(2), Some(6)), "/a");
    assert_eq!(Request::get_http_path("/a?b=1", Some(2), None), "/a");
    assert_eq!(Request::get_http_path("/a#f", None, Some(2)), "/a");
    assert_eq!(Request::get_http_path("/a", None, None), "/a");
    assert!(Request::check_http_path_size("abcdef", 3).is_err());
    assert!(Request::check_http_header_count(5, 3).is_err());
    assert!(Request::check_http_header_key_size("abcdef", 3).is_err());
    assert!(Request::check_http_header_value_size("abcdef", 3).is_err());
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    let mut querys: RequestQuerys = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(Request::fill_http_querys("barefirst", &mut querys, 10).is_ok());
    querys.clear();
    assert!(Request::fill_http_querys("=skip&a=1&a=2&flag&flag&&b=3", &mut querys, 10).is_ok());
    assert_eq!(querys.get("a").map(VecDeque::len), Some(2));
    assert!(querys.contains_key("flag"));
    assert!(Request::fill_http_querys("c=1&d=2", &mut querys, 1).is_err());
    assert!(Request::fill_http_querys("bare1&bare2", &mut querys, 1).is_err());
    return_header_entry(("k1".to_string(), VecDeque::from(["v1".to_string()])));
    return_header_entry((
        "k2".to_string(),
        VecDeque::from(["v1".to_string(), "v2".to_string()]),
    ));
    let mut querys2: RequestQuerys = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(Request::fill_http_querys("x=1&y=2", &mut querys2, 10).is_ok());
    for _ in 0..MAX_POOLED_HEADER_ENTRIES {
        return_header_entry(("p".to_string(), VecDeque::from(["v".to_string()])));
    }
    let mut querys3: RequestQuerys = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    assert!(Request::fill_http_querys("dup=1&dup=2", &mut querys3, 10).is_ok());
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    let mut req: Request = Request::default();
    let mut line_buf: String = String::new();
    let wire_non_ascii: &[u8] = "GET /café?q=1 HTTP/1.1\r\nHost: localhost\nX-Id: 1\nX-Fourteen-Chr: 1\nX-Seventeen-Chars: 1\nX-Dup: a\nX-Dup: b\n\n".as_bytes();
    return_header_entry((
        "multi".to_string(),
        VecDeque::from(["1".to_string(), "2".to_string()]),
    ));
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    assert!(
        req.parse_http_head_from_slice(
            wire_non_ascii,
            &RequestConfig::low_security(),
            &mut line_buf,
            &mut local_pool,
        )
        .is_ok()
    );
    assert_eq!(req.get_header("X-Dup").len(), 2);
    assert_eq!(req.get_header_back("X-Dup"), "b");
    let long_upper_key: String = format!("X-{}", "A".repeat(80));
    assert_eq!(req.try_get_header(&long_upper_key), None);
    req.reset();
    for _ in 0..MAX_POOLED_HEADER_ENTRIES {
        return_header_entry(("p".to_string(), VecDeque::from(["v".to_string()])));
    }
    assert!(
        req.parse_http_head_from_slice(
            b"GET / HTTP/1.1\r\nHost: ex\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n",
            &RequestConfig::default(),
            &mut line_buf,
            &mut local_pool,
        )
        .is_ok()
    );
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    for bad_wire in [
        b"GET /\xFF HTTP/1.1\r\nHost: ex\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: ex\r\nX-Bin: \xFF\xFE\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n".as_slice(),
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
    ] {
        req.reset();
        assert!(
            req.parse_http_head_from_slice(
                bad_wire,
                &RequestConfig::default(),
                &mut line_buf,
                &mut local_pool,
            )
            .is_err()
        );
    }
    let mut header_buf: String = String::new();
    let mut cfg_val_unlim: RequestConfig = RequestConfig::default();
    cfg_val_unlim.set_max_header_value_size(DEFAULT_LOW_SECURITY_MAX_HEADER_VALUE_SIZE);
    let mut r_ok: BufReader<Cursor<&[u8]>> = BufReader::new(Cursor::new(
        b"Host: ex\r\nX-Tab: a\tb\r\nX-Rep: 1\r\nX-Rep: 2\r\n\r\n".as_slice(),
    ));
    req.reset();
    req.set_version(HttpVersion::Http1_1);
    return_header_entry((
        "m".to_string(),
        VecDeque::from(["1".to_string(), "2".to_string()]),
    ));
    assert!(
        req.get_http_headers(&mut r_ok, &RequestConfig::low_security(), &mut header_buf)
            .await
            .is_ok()
    );
    let mut r_ok2: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new(b"Host: ex\r\n\r\n".as_slice()));
    req.reset();
    req.set_version(HttpVersion::Http1_1);
    assert!(
        req.get_http_headers(&mut r_ok2, &cfg_val_unlim, &mut header_buf)
            .await
            .is_ok()
    );
    let slow_bad_headers: [(HttpVersion, &[u8]); 10] = [
        (HttpVersion::Http1_1, b" Fold: 1\r\n\r\n"),
        (HttpVersion::Http1_1, b": val\r\n\r\n"),
        (HttpVersion::Http1_1, b"Bad@Key: val\r\n\r\n"),
        (HttpVersion::Http1_1, b"X-A: a\x01b\r\n\r\n"),
        (HttpVersion::Http1_1, b"X-A: a\x7fb\r\n\r\n"),
        (HttpVersion::Http1_0, b"Transfer-Encoding: chunked\r\n\r\n"),
        (
            HttpVersion::Http1_1,
            b"Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
        (HttpVersion::Http1_1, b"Host: a\r\nHost: b\r\n\r\n"),
        (HttpVersion::Http1_1, b"Host: bad host\r\n\r\n"),
        (
            HttpVersion::Http1_1,
            b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        ),
    ];
    for (ver, raw) in slow_bad_headers {
        req.reset();
        req.set_version(ver);
        let mut reader: BufReader<Cursor<&[u8]>> = BufReader::new(Cursor::new(raw));
        assert!(
            req.get_http_headers(&mut reader, &RequestConfig::default(), &mut header_buf)
                .await
                .is_err()
        );
    }
    for raw in [
        b"Host: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n".as_slice(),
        b"X-Only: 1\r\n\r\n".as_slice(),
    ] {
        req.reset();
        req.set_version(HttpVersion::Http1_1);
        let mut reader: BufReader<Cursor<&[u8]>> = BufReader::new(Cursor::new(raw));
        assert!(
            req.get_http_headers(&mut reader, &RequestConfig::default(), &mut header_buf)
                .await
                .is_err()
        );
    }
    let mut cookie_req: Request = Request::default();
    cookie_req
        .get_mut_headers()
        .insert(COOKIE.to_string(), VecDeque::new());
    assert_eq!(cookie_req.try_get_cookies(), None);
    cookie_req.get_mut_headers().insert(
        COOKIE.to_string(),
        VecDeque::from(["a=1".to_string(), "b=2; a=9".to_string()]),
    );
    let merged_cookies: HashMapXxHash3_64<String, String> = cookie_req.try_get_cookies().unwrap();
    assert_eq!(merged_cookies.get("a"), Some(&"1".to_string()));
    assert_eq!(merged_cookies.get("b"), Some(&"2".to_string()));
    let mut json_req: Request = Request::default();
    json_req.set_body(b"42".to_vec());
    let parsed_num: i32 = json_req.get_body_json::<i32>();
    assert_eq!(parsed_num, 42);
    let mut ct_req: Request = Request::default();
    ct_req.get_mut_headers().insert(
        CONTENT_TYPE.to_string(),
        VecDeque::from(["multipart/form-data; bare; charset=utf-8; boundary=\"abc\"".to_string()]),
    );
    assert_eq!(
        ct_req.try_get_content_type_parameter("boundary"),
        Some("abc".to_string())
    );
    ct_req.get_mut_headers().insert(
        CONTENT_TYPE.to_string(),
        VecDeque::from(["multipart/form-data; boundary=".to_string()]),
    );
    assert_eq!(ct_req.try_get_content_type_parameter("boundary"), None);
    let mut up_req: Request = Request::default();
    assert_eq!(
        up_req.get_upgrade_type(),
        UpgradeType::Unknown(String::new())
    );
    assert!(up_req.is_unknown_upgrade_type());
    up_req
        .get_mut_headers()
        .insert(UPGRADE.to_string(), VecDeque::from(["ab".to_string()]));
    assert!(!up_req.is_tls_upgrade_type());
    assert!(up_req.is_unknown_upgrade_type());
    up_req.get_mut_headers().insert(
        UPGRADE.to_string(),
        VecDeque::from(["websocket".to_string()]),
    );
    assert_eq!(up_req.get_upgrade_type(), UpgradeType::WebSocket);
    assert!(!up_req.is_unknown_upgrade_type());
    up_req
        .get_mut_headers()
        .insert(UPGRADE.to_string(), VecDeque::from(["h2c".to_string()]));
    assert!(!up_req.is_unknown_upgrade_type());
    up_req
        .get_mut_headers()
        .insert(UPGRADE.to_string(), VecDeque::from(["TLS/1.2".to_string()]));
    assert!(!up_req.is_unknown_upgrade_type());
    up_req.get_mut_headers().insert(
        UPGRADE.to_string(),
        VecDeque::from(["custom-proto".to_string()]),
    );
    assert!(up_req.is_unknown_upgrade_type());
    let mut ka_req: Request = Request::default();
    ka_req
        .get_mut_headers()
        .insert("x-other".to_string(), VecDeque::from(["1".to_string()]));
    ka_req.set_version(HttpVersion::Http1_0);
    assert!(!ka_req.is_enable_keep_alive());
    ka_req.get_mut_headers().insert(
        UPGRADE.to_string(),
        VecDeque::from(["websocket".to_string()]),
    );
    assert!(ka_req.is_enable_keep_alive());
    ka_req.get_mut_headers().insert(
        CONNECTION.to_string(),
        VecDeque::from([KEEP_ALIVE.to_string()]),
    );
    assert!(ka_req.is_enable_keep_alive());
    ka_req.get_mut_headers().insert(
        CONNECTION.to_string(),
        VecDeque::from(["Upgrade, Keep-Alive".to_string()]),
    );
    assert!(ka_req.is_enable_keep_alive());
    ka_req.get_mut_headers().insert(
        CONNECTION.to_string(),
        VecDeque::from(["Upgrade".to_string()]),
    );
    assert!(ka_req.is_enable_keep_alive());
}

#[test]
fn test_request_reset_into_and_fast_header_parser_edges() {
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut req: Request = Request::default();
    req.get_mut_querys()
        .insert("k".to_string(), VecDeque::from(["v".to_string()]));
    req.get_mut_querys().insert(
        "q".repeat(MAX_POOLED_HEADER_STRING_CAPACITY + 8),
        VecDeque::from(["v".to_string()]),
    );
    let mut big_q_vals: VecDeque<String> =
        VecDeque::with_capacity(MAX_POOLED_HEADER_VALUE_CAPACITY + 8);
    big_q_vals.push_back("v".to_string());
    req.get_mut_querys().insert("bq".to_string(), big_q_vals);
    req.get_mut_headers().insert(
        "h".repeat(MAX_POOLED_HEADER_STRING_CAPACITY + 8),
        VecDeque::from(["v".to_string()]),
    );
    let mut big_h_vals: VecDeque<String> =
        VecDeque::with_capacity(MAX_POOLED_HEADER_VALUE_CAPACITY + 8);
    big_h_vals.push_back("v".to_string());
    req.get_mut_headers().insert("bh".to_string(), big_h_vals);
    req.reset_into(&mut local_pool);
    assert_eq!(local_pool.len(), 1);
    while local_pool.len() < MAX_POOLED_HEADER_ENTRIES {
        local_pool.push((String::new(), VecDeque::new()));
    }
    req.get_mut_querys()
        .insert("k2".to_string(), VecDeque::from(["v2".to_string()]));
    req.get_mut_headers()
        .insert("h2".to_string(), VecDeque::from(["v2".to_string()]));
    req.reset_into(&mut local_pool);
    assert_eq!(local_pool.len(), MAX_POOLED_HEADER_ENTRIES);
    local_pool.clear();
    let mut line_buf: String = String::new();
    let mut cfg: RequestConfig = RequestConfig::default();
    cfg.set_max_header_key_size(80);
    let long_lower: String = "x-".to_string() + &"a".repeat(66);
    let long_upper: String = "X-".to_string() + &"B".repeat(66);
    let raw: String = format!(
        "GET /ws HTTP/1.0\r\nHost: localhost\r\nUpgrade: websocket\r\nX-Seven: ok\r\nConnection: keep-alive\r\n{long_lower}: 1\r\n{long_upper}: 2\r\n\r\n"
    );
    let parsed: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw.as_bytes(), &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(parsed.unwrap().4);
    assert_eq!(req.try_get_header_front(&long_lower).as_deref(), Some("1"));
    assert_eq!(
        req.try_get_header_front(long_upper.to_ascii_lowercase())
            .as_deref(),
        Some("2")
    );
    let raw_tok_ka: &[u8] =
        b"GET /ka HTTP/1.0\r\nHost: localhost\r\nConnection: Foo, Keep-Alive\r\n\r\n";
    req.reset_into(&mut local_pool);
    line_buf.clear();
    let parsed_ka: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw_tok_ka, &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(parsed_ka.unwrap().4);
    let raw_too_long_key: String = format!(
        "GET / HTTP/1.1\r\nHost: localhost\r\n{}: 1\r\n\r\n",
        "k".repeat(81)
    );
    req.reset_into(&mut local_pool);
    line_buf.clear();
    assert!(matches!(
        req.parse_http_head_from_slice(
            raw_too_long_key.as_bytes(),
            &cfg,
            &mut line_buf,
            &mut local_pool
        ),
        Err(RequestError::HeaderKeyTooLong(_))
    ));
    let mut cookie_req: Request = Request::default();
    cookie_req
        .get_mut_headers()
        .insert(COOKIE.to_string(), VecDeque::from(["sid=42".to_string()]));
    assert_eq!(cookie_req.try_get_cookie_ref("sid"), Some("42"));
    assert_eq!(cookie_req.try_get_cookie_ref("missing"), None);
    let long_dup_upper: String = format!("X-{}", "A".repeat(66));
    let raw_dup_upper: String = format!(
        "GET /dup HTTP/1.1\r\nHost: localhost\r\n{long_dup_upper}: first\r\n{long_dup_upper}: second\r\n\r\n"
    );
    req.reset_into(&mut local_pool);
    line_buf.clear();
    let _: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(
            raw_dup_upper.as_bytes(),
            &cfg,
            &mut line_buf,
            &mut local_pool,
        )
        .unwrap();
    assert_eq!(
        req.try_get_header(long_dup_upper.to_ascii_lowercase())
            .unwrap()
            .len(),
        2
    );
    let mut low_hdrs: RequestHeaders = HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    Request::insert_http_header(&mut low_hdrs, "x-low", "one");
    Request::insert_http_header(&mut low_hdrs, "x-low", "two");
    assert_eq!(low_hdrs.get("x-low").unwrap().len(), 2);
    let raw_bloom_collision: &[u8] =
        b"GET /bloom HTTP/1.1\r\nHost: localhost\r\nx-aa: 1\r\nx-ba: 2\r\nx-aa: 3\r\n\r\n";
    req.reset_into(&mut local_pool);
    line_buf.clear();
    local_pool.push((
        String::new(),
        VecDeque::from(["old1".to_string(), "old2".to_string()]),
    ));
    local_pool.push((String::new(), VecDeque::new()));
    let _: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw_bloom_collision, &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert_eq!(req.try_get_header("x-aa").unwrap().len(), 2);
    assert_eq!(req.try_get_header("x-ba").unwrap().len(), 1);
}

#[test]
fn parse_http_head_reused_headers_covers_all_paths() {
    let cfg: RequestConfig = RequestConfig::low_security();
    let mut req: Request = Request::default();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut line_buf: String = String::new();
    let long_lower: String = format!("x-{}", "a".repeat(66));
    let long_upper: String = format!("X-{}", "B".repeat(66));
    let raw_seed: String = format!(
        "GET /seed HTTP/1.1\r\nHost: localhost\r\nx-multi: m1\r\nx-multi: m2\r\n{long_lower}: lv1\r\nx-stale: old\r\n\r\n"
    );
    let _: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw_seed.as_bytes(), &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    req.reset_preserving_headers(&mut local_pool);
    let raw_reuse: String = format!(
        "GET /reuse HTTP/1.1\r\nHost: localhost\r\nx-multi: single\r\n{long_lower}: lv2\r\n{long_upper}: uv1\r\nx-n1: 1\r\nx-n2: 2\r\nx-n3: 3\r\nx-n4: 4\r\nx-n5: 5\r\nx-n1: 1b\r\nx-n5: 5b\r\n\r\n"
    );
    let _: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw_reuse.as_bytes(), &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert_eq!(
        req.try_get_header("x-multi").unwrap(),
        VecDeque::from(["single".to_string()])
    );
    assert!(req.try_get_header("x-stale").is_none());
    assert_eq!(
        req.try_get_header(&long_lower).unwrap(),
        VecDeque::from(["lv2".to_string()])
    );
    assert_eq!(
        req.try_get_header(long_upper.to_ascii_lowercase()).unwrap(),
        VecDeque::from(["uv1".to_string()])
    );
    assert_eq!(
        req.try_get_header("x-n1").unwrap(),
        VecDeque::from(["1".to_string(), "1b".to_string()])
    );
    assert_eq!(
        req.try_get_header("x-n5").unwrap(),
        VecDeque::from(["5".to_string(), "5b".to_string()])
    );
    req.reset_preserving_headers(&mut local_pool);
    let long_new_lower: String = format!("x-{}", "c".repeat(66));
    let raw_long_new: String =
        format!("GET /long-new HTTP/1.1\r\nHost: localhost\r\n{long_new_lower}: nv\r\n\r\n");
    let _: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(
            raw_long_new.as_bytes(),
            &cfg,
            &mut line_buf,
            &mut local_pool,
        )
        .unwrap();
    assert_eq!(
        req.try_get_header(&long_new_lower).unwrap(),
        VecDeque::from(["nv".to_string()])
    );
    let mut many_raw: String = String::from("GET /many HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..18usize {
        many_raw.push_str(&format!("x-many-{i}: v{i}\r\n"));
    }
    many_raw.push_str("\r\n");
    req.reset_into(&mut local_pool);
    let _: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(many_raw.as_bytes(), &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(req.get_headers().len() > MAX_REUSED_HEADERS);
    req.reset_preserving_headers(&mut local_pool);
    assert!(req.get_headers().is_empty());
}

#[test]
fn simd_header_name_value_and_byte_scan_paths() {
    assert_eq!(find_byte_swar(b"0123456789abcdef\nrest", b'\n'), Some(16));
    assert_eq!(find_byte_swar(b"0123456789abcde\nrest", b'\n'), Some(15));
    assert_eq!(
        find_byte_swar(b"0123456789abcdef0123456789abcdef", b'\n'),
        None
    );
    assert_eq!(find_byte_swar(b"short", b'\n'), None);
    assert_eq!(find_byte_swar(b"short\n", b'\n'), Some(5));
    assert_eq!(
        validate_header_value_swar(b"0123456789abcdef_printable_ascii"),
        Some(true)
    );
    assert_eq!(
        validate_header_value_swar(b"0123456789abcd\tef_tab_inside"),
        Some(true)
    );
    assert_eq!(
        validate_header_value_swar(b"0123456789abcd\xc3\xa9_utf8_chunk"),
        Some(false)
    );
    assert_eq!(
        validate_header_value_swar(b"0123456789abcd\x01f_bad_ctrl"),
        None
    );
    assert_eq!(
        validate_header_value_swar(b"0123456789abcd\x7ff_bad_del"),
        None
    );
    assert_eq!(validate_header_value_swar(b"tail\x7f"), None);
    let mut lower_buf: [MaybeUninit<u8>; STACK_HEADER_KEY_LIMIT] =
        [const { MaybeUninit::uninit() }; STACK_HEADER_KEY_LIMIT];
    let (colon_simd, upper_simd): (usize, bool) =
        scan_header_name_lower(b"X-Custom-Header-Name_1234: value", &mut lower_buf).unwrap();
    assert_eq!(colon_simd, 25);
    assert!(!upper_simd);
    let lowered_slice: &[u8] = unsafe { RawCast::uninit_slice_assume_init(&lower_buf, colon_simd) };
    assert_eq!(lowered_slice, b"x-custom-header-name_1234");
    let (colon_punct, upper_punct): (usize, bool) =
        scan_header_name_lower(b"X-Token!#$%&'*+.^`|~: val", &mut lower_buf).unwrap();
    assert_eq!(colon_punct, 20);
    assert!(!upper_punct);
    let (colon_fast, upper_fast): (usize, bool) =
        scan_header_name_lower(b"User-Agent: bench/1.0", &mut lower_buf).unwrap();
    assert_eq!(colon_fast, 10);
    assert!(!upper_fast);
    assert!(scan_header_name_lower(b":leading", &mut lower_buf).is_err());
    assert!(scan_header_name_lower(b":0123456789abcdef", &mut lower_buf).is_err());
    assert!(scan_header_name_lower(b"no-colon-at-all", &mut lower_buf).is_err());
    assert!(scan_header_name_lower(b"Bad Space: val", &mut lower_buf).is_err());
    let long_upper_line: String = format!("{}: v", "X-Long-Header-Key".repeat(5));
    let (colon_long, upper_long): (usize, bool) =
        scan_header_name_lower(long_upper_line.as_bytes(), &mut lower_buf).unwrap();
    assert_eq!(colon_long, 85);
    assert!(upper_long);
}

#[test]
fn lowercase_fast_headers_and_pool_key_reuse() {
    let cfg: RequestConfig = RequestConfig::default();
    let mut line_buf: String = String::new();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut req: Request = Request::default();
    let raw: &[u8] = b"GET /lower HTTP/1.1\r\nhost: example.com\r\naccept: */*\r\naccept-encoding: gzip\r\nauthorization: Bearer tok\r\nuser-agent: agent/1\r\ncontent-length: 0\r\ncontent-type: text/plain\r\nconnection: keep-alive\r\ncookie: a=1\r\nhcustom: x\r\nacustom: y\r\nucustom: z\r\nccustom: w\r\n\r\n";
    let first: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw, &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(first.is_some());
    assert_eq!(req.get_host(), "example.com");
    assert_eq!(req.try_get_header_front(COOKIE).as_deref(), Some("a=1"));
    req.reset_into(&mut local_pool);
    assert!(!local_pool.is_empty());
    let second: Option<(RequestFraming, usize, usize, usize, bool)> = req
        .parse_http_head_from_slice(raw, &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(second.is_some());
    assert_eq!(req.try_get_header_front(ACCEPT).as_deref(), Some("*/*"));
    assert_eq!(
        req.try_get_header_front(USER_AGENT).as_deref(),
        Some("agent/1")
    );
    assert!(req.has_header("content-Type"));
    assert_eq!(req.try_get_content_type().as_deref(), Some("text/plain"));
    assert!(!req.is_multipart_form_data());
    let mut upper_ct: VecDeque<String> = VecDeque::new();
    upper_ct.push_back("TEXT/HTML; charset=utf-8".to_owned());
    req.get_mut_headers()
        .insert(CONTENT_TYPE.to_owned(), upper_ct);
    assert_eq!(req.try_get_content_type().as_deref(), Some("text/html"));
    let mut mp_ct: VecDeque<String> = VecDeque::new();
    mp_ct.push_back("multipart/form-data".to_owned());
    req.get_mut_headers().insert(CONTENT_TYPE.to_owned(), mp_ct);
    assert!(req.is_multipart_form_data());
    let mut multi_cookie: VecDeque<String> = VecDeque::new();
    multi_cookie.push_back("   ".to_owned());
    multi_cookie.push_back("first=1; shared=orig".to_owned());
    multi_cookie.push_back("second=2; shared=dup".to_owned());
    req.get_mut_headers()
        .insert(COOKIE.to_owned(), multi_cookie);
    let merged_cookies: HashMapXxHash3_64<String, String> = req.try_get_cookies().unwrap();
    assert_eq!(merged_cookies.get("first").map(String::as_str), Some("1"));
    assert_eq!(merged_cookies.get("second").map(String::as_str), Some("2"));
    assert_eq!(
        merged_cookies.get("shared").map(String::as_str),
        Some("orig")
    );
    let long_req_line: &[u8] = b"GET /api/v1/organizations/acme-corp/workspaces/prod/items?a=1#frag HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut req_long: Request = Request::default();
    let parsed_long: Option<(RequestFraming, usize, usize, usize, bool)> = req_long
        .parse_http_head_from_slice(long_req_line, &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(parsed_long.is_some());
    assert_eq!(
        req_long.get_path(),
        "/api/v1/organizations/acme-corp/workspaces/prod/items"
    );
    let bad_long_line: &[u8] =
        b"GET /api/v1/organizations/acme-corp/bad\x7fpath HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut req_bad_long: Request = Request::default();
    assert!(
        req_bad_long
            .parse_http_head_from_slice(bad_long_line, &cfg, &mut line_buf, &mut local_pool)
            .is_err()
    );
    assert!(!req_long.has_header(""));
    assert!(req_long.has_header("Host"));
    assert!(req_long.has_header("hoSt"));
    assert!(is_valid_http_host("api.example.com:8080"));
    assert!(is_valid_http_host("sub.domain.example.com:443"));
    assert!(is_valid_http_host("sub+ok.example.com"));
    assert!(!is_valid_http_host("bad host.example.com"));
    let padded_val_req: &[u8] =
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: val  \r\nX-No-Space:ab\r\n\r\n";
    let mut req_pad: Request = Request::default();
    let parsed_pad: Option<(RequestFraming, usize, usize, usize, bool)> = req_pad
        .parse_http_head_from_slice(padded_val_req, &cfg, &mut line_buf, &mut local_pool)
        .unwrap();
    assert!(parsed_pad.is_some());
    assert_eq!(req_pad.get_header_front("x-pad"), "val");
    assert_eq!(req_pad.get_header_front("x-no-space"), "ab");
}
