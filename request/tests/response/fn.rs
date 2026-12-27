use super::*;

#[test]
fn test_response_default_is_unknown() {
    let response: HttpResponse = HttpResponse::default();
    assert_eq!(response.status_code, HttpStatus::Unknown.code());
    assert_eq!(response.status_code, 0usize);
    assert_eq!(response.reason_phrase, "Unknown");
    assert_eq!(response.version, HttpVersion::Http1_1);
    assert!(response.headers.is_empty());
    assert!(response.body.is_empty());
    assert!(!response.is_success());
    assert!(!response.is_redirect());
}

#[test]
fn test_response_from_bytes_parses_status_headers_body() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    assert_eq!(response.status_code, 200usize);
    assert_eq!(response.reason_phrase, "OK");
    assert_eq!(response.version, HttpVersion::Http1_1);
    assert_eq!(response.headers.len(), 1usize);
    assert_eq!(
        response.get_header("content-type"),
        Some("application/json")
    );
    assert_eq!(response.bytes(), b"hello");
    assert_eq!(response.text(), "hello");
    assert!(response.is_success());
    assert!(!response.is_redirect());
    let long_key: String = "X-".to_owned() + &"A".repeat(70);
    let extra_raw: String =
        format!("HTTP/1.1 200 OK\r\n{long_key}: longval\r\nX-Caf\u{00E9}: utf8val\r\n\r\n");
    let extra_resp: HttpResponse = HttpResponse::from_bytes(extra_raw.as_bytes());
    assert_eq!(extra_resp.get_header(&long_key), Some("longval"));
    assert_eq!(extra_resp.get_header("x-caf\u{00E9}"), Some("utf8val"));
}

#[test]
fn test_response_get_header_is_case_insensitive() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    assert_eq!(
        response.get_header("Content-Type"),
        Some("application/json")
    );
    assert_eq!(
        response.get_header("CONTENT-TYPE"),
        Some("application/json")
    );
    assert_eq!(response.get_header("absent"), None);
}

#[test]
fn test_response_from_bytes_skips_valueless_header() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    assert!(response.get_header("x-empty").is_none());
    assert!(!response.headers.contains_key("x-empty"));
}

#[test]
fn test_response_from_bytes_parses_redirect() {
    let raw: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: http://target.test/\r\n\r\n";
    let response: HttpResponse = HttpResponse::from_bytes(raw);
    assert_eq!(response.status_code, 302usize);
    assert_eq!(response.reason_phrase, "Found");
    assert_eq!(response.get_header("location"), Some("http://target.test/"));
    assert!(response.is_redirect());
    assert!(!response.is_success());
}

#[test]
fn test_response_from_bytes_joins_multi_word_reason_and_body() {
    let raw: &[u8] = b"HTTP/1.1 500 Internal Server Error\r\nX-Trace: t1\r\n\r\nline1\r\nline2";
    let response: HttpResponse = HttpResponse::from_bytes(raw);
    assert_eq!(response.status_code, 500usize);
    assert_eq!(response.reason_phrase, "Internal Server Error");
    assert_eq!(response.get_header("x-trace"), Some("t1"));
    assert_eq!(response.bytes(), b"line1\nline2");
    assert!(!response.is_success());
    assert!(!response.is_redirect());
}

#[test]
fn test_response_from_bytes_falls_back_on_unparsable_status_line() {
    let raw: &[u8] = b"garbage\r\n\r\n";
    let response: HttpResponse = HttpResponse::from_bytes(raw);
    assert_eq!(response.status_code, HttpStatus::Unknown.code());
    assert_eq!(response.reason_phrase, "Unknown");
    assert!(response.version.is_unknown());
    assert!(response.body.is_empty());
}

#[test]
fn test_response_from_bytes_handles_empty_input() {
    let response: HttpResponse = HttpResponse::from_bytes(&[]);
    assert_eq!(response.status_code, HttpStatus::Unknown.code());
    assert_eq!(response.reason_phrase, "Unknown");
    assert!(response.body.is_empty());
    assert!(response.headers.is_empty());
}

#[test]
fn test_response_from_bytes_status_code_needs_three_digits() {
    let raw: &[u8] = b"HTTP/1.1 20 OK\r\n\r\n";
    let response: HttpResponse = HttpResponse::from_bytes(raw);
    assert_eq!(response.status_code, 20usize);
}

#[test]
fn test_response_getters_read_public_fields() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    assert_eq!(response.get_status_code(), response.status_code);
    assert_eq!(response.get_reason_phrase(), &response.reason_phrase);
    assert_eq!(response.get_headers(), &response.headers);
    assert_eq!(response.get_body(), &response.body);
    assert_eq!(response.get_version(), &response.version);
}

#[test]
fn test_response_setters_write_public_fields() {
    let mut response: HttpResponse = HttpResponse::default();
    response.set_status_code(201usize);
    response.set_reason_phrase("Created");
    response.set_version(HttpVersion::Http2);
    response.set_body(vec![b'a', b'b', b'c']);
    assert_eq!(response.status_code, 201usize);
    assert_eq!(response.reason_phrase, "Created");
    assert_eq!(response.version, HttpVersion::Http2);
    assert_eq!(response.bytes(), b"abc");
}

#[test]
fn test_response_set_headers_replaces_map() {
    let mut response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    let mut replacement: HashMapXxHash3_64<String, String> = HttpResponse::new_response_headers();
    replacement.insert("x-only".to_string(), "1".to_string());
    response.set_headers(replacement);
    assert_eq!(response.headers.len(), 1usize);
    assert_eq!(response.get_header("x-only"), Some("1"));
    assert!(response.get_header("content-type").is_none());
}

#[test]
fn test_response_clone_is_equal_by_content() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    let cloned: HttpResponse = response.clone();
    assert_eq!(cloned.status_code, response.status_code);
    assert_eq!(cloned.reason_phrase, response.reason_phrase);
    assert_eq!(cloned.headers, response.headers);
    assert_eq!(cloned.body, response.body);
}

#[test]
fn test_response_decode_without_content_encoding_keeps_body() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    let decoded: HttpResponse = response.decode(4096usize);
    assert_eq!(decoded.body, response.body);
    assert_eq!(decoded.status_code, response.status_code);
    assert_eq!(decoded.reason_phrase, response.reason_phrase);
    assert_eq!(decoded.headers, response.headers);
    assert_eq!(decoded.version, response.version);
}

#[test]
fn test_response_text_replaces_invalid_utf8() {
    let mut response: HttpResponse = HttpResponse::default();
    response.set_body(vec![b'a', 0xff, b'b']);
    assert_eq!(response.bytes(), &[b'a', 0xff, b'b']);
    assert_eq!(response.text(), "a\u{fffd}b");
    assert_eq!(response.text().len(), 5usize);
}

#[test]
fn test_new_response_headers_starts_empty() {
    let mut headers: HashMapXxHash3_64<String, String> = HttpResponse::new_response_headers();
    assert!(headers.is_empty());
    headers.insert("k".to_string(), "v".to_string());
    assert_eq!(headers.len(), 1usize);
    assert_eq!(headers.get("k").map(String::as_str), Some("v"));
}

#[test]
fn test_response_debug_lists_status() {
    let response: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Empty:\r\n\r\nhello",
    );
    let debugged: String = format!("{response:?}");
    assert!(debugged.contains("200"));
    assert!(debugged.contains("OK"));
}

#[test]
fn test_response_from_bytes_parsing_edge_cases_and_helpers() {
    let ws_only: HttpResponse = HttpResponse::from_bytes(b" \t \r\n\r\n");
    assert_eq!(ws_only.get_status_code(), HttpStatus::Unknown.code());
    assert_eq!(ws_only.get_reason_phrase(), "Unknown");
    let leading_tab: HttpResponse = HttpResponse::from_bytes(b" \tHTTP/1.0\t200\tOK \t\r\n\r\n");
    assert_eq!(*leading_tab.get_version(), HttpVersion::Http1_0);
    assert_eq!(leading_tab.get_status_code(), 200);
    assert_eq!(leading_tab.get_reason_phrase(), "OK");
    let h2_resp: HttpResponse = HttpResponse::from_bytes(b"HTTP/2 200 OK");
    assert_eq!(*h2_resp.get_version(), HttpVersion::Http2);
    assert_eq!(h2_resp.get_status_code(), 200);
    assert!(h2_resp.get_headers().is_empty());
    let bad_code: HttpResponse = HttpResponse::from_bytes(b"HTTP/1.1 20x OK\r\n\r\n");
    assert_eq!(bad_code.get_status_code(), HttpStatus::Unknown.code());
    let overflow_code: HttpResponse =
        HttpResponse::from_bytes(b"HTTP/1.1 99999999999999999999999999 OK\r\n\r\n");
    assert_eq!(overflow_code.get_status_code(), HttpStatus::Unknown.code());
    let multi_space: HttpResponse = HttpResponse::from_bytes(b"HTTP/1.1 502 Bad  Gateway\r\n\r\n");
    assert_eq!(multi_space.get_reason_phrase(), "Bad Gateway");
    let tab_reason: HttpResponse = HttpResponse::from_bytes(b"HTTP/1.1 502 Bad\tGateway\r\n\r\n");
    assert_eq!(tab_reason.get_reason_phrase(), "Bad Gateway");
    let bad_utf8_reason: HttpResponse = HttpResponse::from_bytes(b"HTTP/1.1 200 \xff\r\n\r\n");
    assert_eq!(bad_utf8_reason.get_reason_phrase(), "\u{fffd}");
    let no_final_crlf: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nMalformedHeader\r\n: val\r\nX-NoSpace:abc\r\nX-Bin: \xff\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Tail: last",
    );
    assert_eq!(no_final_crlf.get_header("x-nospace"), Some("abc"));
    assert_eq!(no_final_crlf.get_header("x-tail"), Some("last"));
    assert!(no_final_crlf.get_header("x-bin").is_none());
    assert_eq!(no_final_crlf.set_cookies(), vec!["a=1", "b=2"]);
    let trailing_crlf_body: HttpResponse =
        HttpResponse::from_bytes(b"HTTP/1.1 200 OK\r\n\r\nline1\r\n");
    assert_eq!(trailing_crlf_body.bytes(), b"line1");
    let long_key_upper: String = format!("X-{}", "A".repeat(70));
    let long_key_lower: String = long_key_upper.to_ascii_lowercase();
    let mut long_headers: HashMapXxHash3_64<String, String> = HttpResponse::new_response_headers();
    long_headers.insert(long_key_lower, "found".to_owned());
    let mut long_resp: HttpResponse = HttpResponse::default();
    long_resp.set_headers(long_headers);
    assert_eq!(long_resp.get_header(&long_key_upper), Some("found"));
    assert!(long_resp.set_cookies().is_empty());
    let mut cookie_headers: HashMapXxHash3_64<String, String> =
        HttpResponse::new_response_headers();
    cookie_headers.insert("set-cookie".to_owned(), "\n=noname\nsid=ok".to_owned());
    let mut cookie_resp: HttpResponse = HttpResponse::default();
    cookie_resp.set_headers(cookie_headers);
    let parsed_cookies: HashMapXxHash3_64<String, String> = cookie_resp.try_get_cookies().unwrap();
    assert_eq!(parsed_cookies.len(), 1);
    assert_eq!(parsed_cookies.get("sid").map(String::as_str), Some("ok"));
    let compressed: Vec<u8> = Compress::Gzip.encode(b"compressed-body", 4096).into_owned();
    let mut gzip_headers: HashMapXxHash3_64<String, String> = HttpResponse::new_response_headers();
    gzip_headers.insert("content-encoding".to_owned(), "gzip".to_owned());
    let mut gzip_resp: HttpResponse = HttpResponse::default();
    gzip_resp.set_headers(gzip_headers);
    gzip_resp.set_body(compressed);
    gzip_resp.decode_in_place(4096);
    assert_eq!(gzip_resp.bytes(), b"compressed-body");
    let mut edge_wire: Vec<u8> = Vec::new();
    edge_wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nServer:\r\nDate: caf\xc3\xa9\r\nVary: \xff\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nset-cookie: c=3\r\n\r\n");
    let edge_resp: HttpResponse = HttpResponse::from_bytes(&edge_wire);
    assert_eq!(edge_resp.get_header("date"), Some("café"));
    assert!(edge_resp.get_header("vary").is_none());
    assert!(edge_resp.get_header("server").is_none());
    assert_eq!(edge_resp.set_cookies(), vec!["a=1", "b=2", "c=3"]);
    let lower_first_cookie: HttpResponse =
        HttpResponse::from_bytes(b"HTTP/1.1 200 OK\r\nset-cookie: first=1\r\n\r\n");
    assert_eq!(lower_first_cookie.set_cookies(), vec!["first=1"]);
    let upper_cookies: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 200 OK\r\nSET-COOKIE: u1=1\r\nSET-COOKIE: u2=2\r\n\r\n",
    );
    assert_eq!(upper_cookies.set_cookies(), vec!["u1=1", "u2=2"]);
    let exact_64: String = format!("X-{}", "A".repeat(62));
    let exact_64_empty: String = format!("X-{}", "B".repeat(62));
    let exact_65: String = format!("X-{}", "C".repeat(63));
    let mut simd_wire: Vec<u8> = Vec::new();
    simd_wire.extend_from_slice(
        format!(
            "HTTP/1.1 200 OK\r\n{exact_64}: val64\r\n{exact_64_empty}:\r\n{exact_65}: val65\r\n:0123456789abcdef\r\nX-Fifteen-Chars:\r\nX-Long-Header-Key-NoVal:\r\nX-Long Bad Header: spaced\r\nX-Long+Header!Name: tchar\r\n Set-Cookie: s1=1\r\n Set-Cookie: s2=2\r\n"
        )
        .as_bytes(),
    );
    simd_wire.extend_from_slice(b"\xff-Bad: val\r\n\r\n");
    let simd_resp: HttpResponse = HttpResponse::from_bytes(&simd_wire);
    assert_eq!(simd_resp.get_header(&exact_64), Some("val64"));
    assert!(simd_resp.get_header(&exact_64_empty).is_none());
    assert_eq!(simd_resp.get_header(&exact_65), Some("val65"));
    assert_eq!(simd_resp.get_header("x-long bad header"), Some("spaced"));
    assert_eq!(simd_resp.get_header("x-long+header!name"), Some("tchar"));
    assert_eq!(simd_resp.set_cookies(), vec!["s1=1", "s2=2"]);
}
