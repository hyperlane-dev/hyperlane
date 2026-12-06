use super::*;

#[test]
fn response_default() {
    let response: Response = Response::default();
    assert_eq!(response.get_status_code(), 200);
    assert_eq!(response.get_reason_phrase(), "OK");
    assert!(response.get_headers().is_empty());
    assert!(response.get_body().is_empty());
}

#[test]
fn response_reason_phrase_follows_the_status_code() {
    let mut response: Response = Response::default();
    response.set_status_code(404);
    let _: Vec<u8> = response.build();
    assert_eq!(response.get_reason_phrase(), "Not Found");
}

#[test]
fn response_keeps_the_reason_phrase_that_was_set() {
    let mut response: Response = Response::default();
    response.set_reason_phrase("Gone");
    response.set_status_code(410);
    let _: Vec<u8> = response.build();
    assert_eq!(response.get_reason_phrase(), "Gone");
}

#[test]
fn response_reset_restores_the_phrase_of_the_default_status() {
    let mut response: Response = Response::default();
    response.set_status_code(404);
    let _: Vec<u8> = response.build();
    assert_eq!(response.get_reason_phrase(), "Not Found");
    response.reset();
    assert_eq!(response.get_reason_phrase(), "OK");
}

#[test]
fn response_build_writes_the_status_line_and_the_headers() {
    let mut response: Response = Response::default();
    response.set_header("connection", "keep-alive");
    let data: Vec<u8> = response.build();
    let text: String = String::from_utf8_lossy(&data).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.contains("connection:keep-alive\r\n"), "{text:?}");
    assert!(text.contains("content-length:0\r\n"), "{text:?}");
    assert!(text.ends_with("\r\n\r\n"), "{text:?}");
}

#[test]
fn response_build_writes_the_exact_bytes() {
    let mut response: Response = Response::default();
    response.set_header("connection", "keep-alive");
    response.set_status_code(200);
    let data: Vec<u8> = response.build();
    assert_eq!(
        String::from_utf8_lossy(&data),
        "HTTP/1.1 200 OK\r\ncontent-length:0\r\nconnection:keep-alive\r\n\
         content-type:text/html; charset=utf-8\r\n\r\n"
    );
}

#[test]
fn response_build_writes_the_exact_bytes_of_a_response_with_a_body() {
    let mut response: Response = Response::default();
    response.set_status_code(404);
    response.set_body("hello");
    let data: Vec<u8> = response.build();
    assert_eq!(
        String::from_utf8_lossy(&data),
        "HTTP/1.1 404 Not Found\r\ncontent-length:5\r\nconnection:keep-alive\r\n\
         content-type:text/html; charset=utf-8\r\n\r\nhello"
    );
}

#[test]
fn response_build_writes_the_exact_bytes_of_a_response_with_a_long_length() {
    let mut response: Response = Response::default();
    response.set_body(vec![b'x'; 1234]);
    let data: Vec<u8> = response.build();
    let text: String = String::from_utf8_lossy(&data).into_owned();
    assert!(
        text.starts_with(
            "HTTP/1.1 200 OK\r\ncontent-length:1234\r\nconnection:keep-alive\r\n\
             content-type:text/html; charset=utf-8\r\n\r\n"
        ),
        "{text:?}"
    );
    assert_eq!(data.len(), 1336);
}

fn response_wire_parts(data: &[u8]) -> (&str, &[u8]) {
    let separator: &[u8] = b"\r\n\r\n";
    let end: usize = data
        .windows(separator.len())
        .position(|window: &[u8]| window == separator)
        .expect("response has no header terminator");
    let head: &str = str::from_utf8(&data[..end]).expect("response head is not UTF-8");
    (head, &data[end + separator.len()..])
}

fn response_wire_header_values<'a>(head: &'a str, key: &str) -> Vec<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line: &str| line.split_once(':'))
        .filter_map(|(name, value): (&str, &str)| {
            name.eq_ignore_ascii_case(key).then_some(value.trim())
        })
        .collect()
}

#[test]
fn response_build_early_hints_omits_body_and_framing_headers() {
    let mut response: Response = Response::default();
    response.set_status_code(103);
    response.set_header(TRANSFER_ENCODING, CHUNKED);
    response.set_body("discard me");

    let data: Vec<u8> = response.build();
    let (head, body): (&str, &[u8]) = response_wire_parts(&data);
    let lengths: Vec<&str> = response_wire_header_values(head, CONTENT_LENGTH);
    let encodings: Vec<&str> = response_wire_header_values(head, TRANSFER_ENCODING);

    assert!(head.starts_with("HTTP/1.1 103 Early Hints\r\n"), "{head:?}");
    assert_eq!(
        (lengths, encodings, body),
        (Vec::<&str>::new(), Vec::<&str>::new(), b"".as_slice()),
        "{head:?}"
    );
}

#[test]
fn response_build_no_content_omits_body_and_framing_headers() {
    let mut response: Response = Response::default();
    response.set_status_code(204);
    response
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["10".to_owned()]));
    response.set_header(TRANSFER_ENCODING, CHUNKED);
    response.set_body("discard me");

    let data: Vec<u8> = response.build();
    let (head, body): (&str, &[u8]) = response_wire_parts(&data);
    let lengths: Vec<&str> = response_wire_header_values(head, CONTENT_LENGTH);
    let encodings: Vec<&str> = response_wire_header_values(head, TRANSFER_ENCODING);

    assert!(head.starts_with("HTTP/1.1 204 No Content\r\n"), "{head:?}");
    assert_eq!(
        (lengths, encodings, body),
        (Vec::<&str>::new(), Vec::<&str>::new(), b"".as_slice()),
        "{head:?}"
    );
}

#[test]
fn response_build_reset_content_writes_zero_length_even_for_event_stream() {
    let mut response: Response = Response::default();
    response.set_status_code(205);
    response.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    response.set_header(TRANSFER_ENCODING, CHUNKED);
    response.set_body("data: ignored\n\n");

    let data: Vec<u8> = response.build();
    let (head, body): (&str, &[u8]) = response_wire_parts(&data);
    let lengths: Vec<&str> = response_wire_header_values(head, CONTENT_LENGTH);
    let encodings: Vec<&str> = response_wire_header_values(head, TRANSFER_ENCODING);

    assert!(
        head.starts_with("HTTP/1.1 205 Reset Content\r\n"),
        "{head:?}"
    );
    assert_eq!(
        (lengths, encodings, body),
        (vec!["0"], Vec::<&str>::new(), b"".as_slice()),
        "{head:?}"
    );
}

#[test]
fn response_build_not_modified_preserves_etag_without_body_or_generated_length() {
    let mut response: Response = Response::default();
    response.set_status_code(304);
    response.set_header(ETAG, "\"revision-1\"");
    response.set_body("discard me");

    let data: Vec<u8> = response.build();
    let (head, body): (&str, &[u8]) = response_wire_parts(&data);
    let lengths: Vec<&str> = response_wire_header_values(head, CONTENT_LENGTH);
    let etags: Vec<&str> = response_wire_header_values(head, ETAG);

    assert!(
        head.starts_with("HTTP/1.1 304 Not Modified\r\n"),
        "{head:?}"
    );
    assert_eq!(
        (lengths, etags, body),
        (Vec::<&str>::new(), vec!["\"revision-1\""], b"".as_slice()),
        "{head:?}"
    );
}

#[test]
fn response_build_head_preserves_encoding_without_generating_a_length() {
    let mut response: Response = Response::default();
    response.set_body(b"representation");
    let _: Vec<u8> = response.build();
    response.set_header(CONTENT_ENCODING, GZIP);
    let data: Vec<u8> = response.build_head();
    let (head, body): (&str, &[u8]) = response_wire_parts(&data);
    assert!(body.is_empty());
    assert!(response_wire_header_values(head, CONTENT_LENGTH).is_empty());
    assert_eq!(response_wire_header_values(head, CONTENT_ENCODING), [GZIP]);
    assert_eq!(response.get_body(), b"representation");
}

#[test]
fn response_build_head_omits_length_when_no_representation_was_provided() {
    let data: Vec<u8> = Response::default().build_head();
    let (head, body): (&str, &[u8]) = response_wire_parts(&data);
    assert!(body.is_empty());
    assert!(response_wire_header_values(head, CONTENT_LENGTH).is_empty());
}

#[test]
fn response_build_announces_the_length_of_the_body() {
    let mut response: Response = Response::default();
    response.set_body("hello");
    let data: Vec<u8> = response.build();
    let text: String = String::from_utf8_lossy(&data).into_owned();
    assert!(text.contains("content-length:5\r\n"), "{text:?}");
    assert!(text.ends_with("hello"), "{text:?}");
}

#[test]
fn response_build_announces_the_length_of_a_large_body() {
    let mut response: Response = Response::default();
    let body: Vec<u8> = vec![b'x'; 1234];
    response.set_body(body);
    let data: Vec<u8> = response.build();
    let text: String = String::from_utf8_lossy(&data).into_owned();
    assert!(text.contains("content-length:1234\r\n"), "{text:?}");
}

#[test]
fn response_header_operations() {
    let mut response: Response = Response::default();
    response.set_header("content-type", "application/json");
    assert!(response.has_header("content-type"));
    assert!(!response.has_header("authorization"));
    assert_eq!(response.get_header_size("content-type"), 1);
    assert_eq!(
        response.try_get_header_front("content-type"),
        Some("application/json".to_string())
    );
    assert_eq!(
        response.try_get_header_back("content-type"),
        Some("application/json".to_string())
    );
    assert_eq!(response.get_headers_size(), 1);
}

#[test]
fn response_set_header_reuses_entry_and_replaces_repeated_values() {
    let mut response: Response = Response::default();
    response.add_header("x-custom", "first");
    response.add_header("x-custom", "second");
    response.set_header("x-custom", "replacement");
    assert_eq!(response.get_header_size("x-custom"), 1);
    assert_eq!(response.get_header_back("x-custom"), "replacement");
    response.set_header("x-custom", "again");
    assert_eq!(response.get_header_back("x-custom"), "again");
    response.set_header("content-length", "incorrect");
    assert!(!response.has_header("content-length"));
    response.reset();
    response.set_header("x-custom", "next request");
    assert_eq!(response.get_header_back("x-custom"), "next request");
}

#[test]
fn response_build_fills_empty_default_headers() {
    let mut response: Response = Response::default();
    response
        .get_mut_headers()
        .insert("connection".to_owned(), VecDeque::new());
    response
        .get_mut_headers()
        .insert("content-type".to_owned(), VecDeque::new());
    let _: Vec<u8> = response.build();
    assert_eq!(response.get_header_back("connection"), "keep-alive");
    assert_eq!(
        response.get_header_back("content-type"),
        "text/html; charset=utf-8"
    );
}

#[test]
fn response_add_header() {
    let mut response: Response = Response::default();
    response.add_header("x-custom", "value1");
    response.add_header("x-custom", "value2");
    assert_eq!(response.get_header_size("x-custom"), 2);
    assert!(response.has_header_value("x-custom", "value1"));
    assert!(response.has_header_value("x-custom", "value2"));
}

#[test]
fn response_remove_header() {
    let mut response: Response = Response::default();
    response.set_header("x-custom", "value");
    assert!(response.has_header("x-custom"));
    response.remove_header("x-custom");
    assert!(!response.has_header("x-custom"));
}

#[test]
fn response_remove_header_value() {
    let mut response: Response = Response::default();
    response.add_header("x-custom", "value1");
    response.add_header("x-custom", "value2");
    response.remove_header_value("x-custom", "value1");
    assert!(response.has_header("x-custom"));
    assert!(!response.has_header_value("x-custom", "value1"));
    assert!(response.has_header_value("x-custom", "value2"));
}

#[test]
fn response_clear_headers() {
    let mut response: Response = Response::default();
    response.set_header("header1", "value1");
    response.set_header("header2", "value2");
    assert_eq!(response.get_headers_size(), 2);
    response.clear_headers();
    assert_eq!(response.get_headers_size(), 0);
}

#[test]
fn response_body_operations() {
    let mut response: Response = Response::default();
    response.set_body(b"hello world");
    assert_eq!(response.get_body(), b"hello world");
    assert_eq!(response.get_body_string(), "hello world");
}

#[test]
fn response_body_json() {
    let json: &'static str = r#"{"name":"test","value":123}"#;
    let mut response: Response = Response::default();
    response.set_body(json.as_bytes());
    #[derive(Debug, Deserialize, PartialEq)]
    struct TestData {
        name: String,
        value: i32,
    }
    let result: TestData = response.try_get_body_json().unwrap();
    assert_eq!(result.name, "test");
    assert_eq!(result.value, 123);
}

#[test]
fn response_cookie_operations() {
    let mut response: Response = Response::default();
    response.set_header("set-cookie", "session_id=abc123");
    let cookies: HashMapXxHash3_64<String, String> = response.get_cookies();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies.get("session_id"), Some(&"abc123".to_string()));
}

#[test]
fn response_try_get_cookies() {
    let response: Response = Response::default();
    assert!(response.try_get_cookies().is_none());
    let mut response: Response = Response::default();
    response.set_header("set-cookie", "user_id=xyz789");
    let cookies_opt: Option<HashMapXxHash3_64<String, String>> = response.try_get_cookies();
    assert!(cookies_opt.is_some());
    let cookies: HashMapXxHash3_64<String, String> = cookies_opt.unwrap();
    assert_eq!(cookies.get("user_id"), Some(&"xyz789".to_string()));
}

#[test]
fn response_try_get_cookie() {
    let mut response: Response = Response::default();
    response.set_header("set-cookie", "token=secret123; secure");
    assert_eq!(
        response.try_get_cookie("token"),
        Some("secret123".to_string())
    );
    assert_eq!(response.try_get_cookie("not_exist"), None);
}

#[test]
fn response_get_cookie() {
    let mut response: Response = Response::default();
    response.set_header("set-cookie", "theme=dark; path=/");
    assert_eq!(response.get_cookie("theme"), "dark".to_string());
}

#[test]
#[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
fn response_get_cookie_panic() {
    let response: Response = Response::default();
    let _: String = response.get_cookie("not_exist");
}

#[test]
#[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
fn response_get_cookies_panic() {
    let response: Response = Response::default();
    let _: HashMapXxHash3_64<String, String> = response.get_cookies();
}

#[test]
fn response_error_display() {
    let error: ResponseError = ResponseError::NotFoundStream;
    assert_eq!(format!("{error}"), "Not found stream");
    let error: ResponseError = ResponseError::ConnectionClosed;
    assert_eq!(format!("{error}"), "Connection has been closed");
    let error: ResponseError = ResponseError::Terminated;
    assert_eq!(format!("{error}"), "Current processing has been terminated");
    let error: ResponseError = ResponseError::Send("network error".to_string());
    assert_eq!(format!("{error}"), "Send error: network error");
}

#[test]
fn response_error_from_io() {
    let io_error: io::Error = io::Error::other("test error");
    let response_error: ResponseError = ResponseError::from(io_error);
    assert!(matches!(response_error, ResponseError::Send(_)));
}

#[test]
fn response_accessors_batch_headers_cookies_and_errors() {
    assert_eq!(
        ResponseError::FlushError("err".to_string()).to_string(),
        "Flush error: err"
    );
    assert_eq!(ResponseError::Unknown.to_string(), "Unknown error");
    let mut resp: Response = Response::default();
    resp.set_reason_phrase("Bad\r\nPhrase");
    assert_eq!(resp.get_reason_phrase(), "OK");
    resp.set_header("", "v");
    resp.set_header("Bad Key", "v");
    resp.add_header("Bad Key", "v");
    resp.add_header("x-val", "bad\r\n");
    resp.clear_headers();
    assert!(!resp.has_header_value("missing", "v"));
    resp.set_headers_batch::<&str, &str>(&[]);
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    return_header_entry(("p1".to_string(), VecDeque::from(["a".to_string()])));
    return_header_entry((
        "p2".to_string(),
        VecDeque::from(["a".to_string(), "b".to_string()]),
    ));
    return_header_entry(("p3".to_string(), VecDeque::new()));
    resp.set_headers_batch(&[
        ("Bad Key", "1"),
        ("Content-Length", "9"),
        ("x-badval", "a\r\nb"),
        ("x-one", "1"),
        ("x-two", "2"),
        ("x-three", "3"),
        ("x-four", "4"),
    ]);
    resp.get_mut_headers()
        .insert("x-empty-list".to_string(), VecDeque::new());
    resp.set_headers_batch(&[
        ("x-one", "updated"),
        ("x-empty-list", "filled"),
        ("x-brand-new", "fresh"),
    ]);
    assert_eq!(
        resp.try_get_header("x-one"),
        Some(VecDeque::from(["updated".to_string()]))
    );
    assert_eq!(
        resp.get_header("x-empty-list"),
        VecDeque::from(["filled".to_string()])
    );
    assert_eq!(resp.get_header_front("x-two"), "2");
    assert!(resp.get_headers_values_size() >= 4);
    resp.remove_header_value("nonexistent", "v");
    resp.remove_header_value("x-four", "4");
    assert!(!resp.has_header("x-four"));
    return_header_entry((
        "multi".to_string(),
        VecDeque::from(["1".to_string(), "2".to_string()]),
    ));
    resp.add_header("x-add-recycled", "ok");
    return_header_entry((
        "multi2".to_string(),
        VecDeque::from(["1".to_string(), "2".to_string()]),
    ));
    resp.set_header("x-set-recycled", "ok");
    resp.set_body(b"123");
    let num: i32 = resp.get_body_json::<i32>();
    assert_eq!(num, 123);
    let mut cookie_resp: Response = Response::default();
    cookie_resp.add_header("x-other", "1");
    cookie_resp.add_header(SET_COOKIE, "bad name=1");
    cookie_resp.add_header(SET_COOKIE, "broken");
    cookie_resp.add_header(SET_COOKIE, "sid=bad\x01val");
    cookie_resp.add_header(SET_COOKIE, "sid=good; Path=/");
    let parsed_cookies: HashMapXxHash3_64<String, String> = cookie_resp.try_get_cookies().unwrap();
    assert_eq!(parsed_cookies.get("sid"), Some(&"good".to_string()));
    assert_eq!(cookie_resp.try_get_cookie(""), None);
    assert_eq!(cookie_resp.try_get_cookie("bad name"), None);
    assert_eq!(cookie_resp.try_get_cookie("sid"), Some("good".to_string()));
    let mut bad_cookie_resp: Response = Response::default();
    bad_cookie_resp.add_header("x-other", "1");
    bad_cookie_resp.add_header(SET_COOKIE, "broken");
    bad_cookie_resp.get_mut_headers().insert(
        SET_COOKIE.to_string(),
        VecDeque::from(["broken".to_string(), "sid=bad\x01val".to_string()]),
    );
    assert_eq!(bad_cookie_resp.try_get_cookie("sid"), None);
}

#[test]
fn response_build_into_head_into_fast_and_slow_wire_paths() {
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    return_header_entry(("p1".to_string(), VecDeque::from(["v".to_string()])));
    return_header_entry((
        "p2".to_string(),
        VecDeque::from(["v1".to_string(), "v2".to_string()]),
    ));
    return_header_entry(("p3".to_string(), VecDeque::new()));
    let mut fast_empty_body: Response = Response::default();
    let _: Vec<u8> = fast_empty_body.build();
    fast_empty_body.reset();
    let _: Vec<u8> = fast_empty_body.build();
    for version in [
        HttpVersion::Http2,
        HttpVersion::Http3,
        HttpVersion::Http1_0,
        HttpVersion::Unknown("HTTP/4.0".to_string()),
        HttpVersion::Unknown("BAD\r\n".to_string()),
        HttpVersion::Unknown(String::new()),
    ] {
        let mut r: Response = Response::default();
        r.set_version(version);
        r.set_body(b"hi");
        let mut out: Vec<u8> = Vec::new();
        r.build_into(&mut out);
        assert!(!out.is_empty());
    }
    let mut bad_phrase_resp: Response = Response::default();
    bad_phrase_resp.get_mut_reason_phrase().clear();
    let _: Vec<u8> = bad_phrase_resp.build();
    assert_eq!(bad_phrase_resp.get_reason_phrase(), OK);
    let mut invalid_phrase_resp: Response = Response::default();
    *invalid_phrase_resp.get_mut_reason_phrase() = "Bad\r\n".to_string();
    let _: Vec<u8> = invalid_phrase_resp.build();
    assert_eq!(invalid_phrase_resp.get_reason_phrase(), OK);
    for status in [100_usize, 204, 205, 304] {
        let mut r: Response = Response::default();
        r.set_status_code(status);
        let wire: Vec<u8> = r.build();
        assert!(!wire.is_empty());
        let mut r_into: Response = Response::default();
        r_into.set_status_code(status);
        r_into.set_header("x-a", "1");
        let mut out: Vec<u8> = Vec::new();
        r_into.build_into(&mut out);
        assert!(!out.is_empty());
    }
    let mut non_canon_cl: Response = Response::default();
    non_canon_cl.get_mut_headers().insert(
        CONTENT_LENGTH.to_string(),
        VecDeque::from(["5".to_string()]),
    );
    non_canon_cl.get_mut_headers().insert(
        "Content-Length".to_string(),
        VecDeque::from(["99".to_string()]),
    );
    non_canon_cl.get_mut_headers().insert(
        "x-fourteen-chr".to_string(),
        VecDeque::from(["1".to_string()]),
    );
    non_canon_cl.get_mut_headers().insert(
        "x-twelve-chr".to_string(),
        VecDeque::from(["1".to_string()]),
    );
    non_canon_cl.get_mut_headers().insert(
        "x-sixteen-header".to_string(),
        VecDeque::from(["1".to_string()]),
    );
    non_canon_cl.get_mut_headers().insert(
        "x-seventeen-chars".to_string(),
        VecDeque::from(["1".to_string()]),
    );
    non_canon_cl
        .get_mut_headers()
        .insert("Bad Key".to_string(), VecDeque::from(["1".to_string()]));
    non_canon_cl.get_mut_headers().insert(
        "x-bad-val".to_string(),
        VecDeque::from(["a\r\nb".to_string()]),
    );
    non_canon_cl.set_body(b"hello");
    let wire_non_canon: Vec<u8> = non_canon_cl.build();
    assert!(wire_non_canon.ends_with(b"hello"));
    let mut gzip_resp: Response = Response::default();
    gzip_resp.set_header(CONTENT_ENCODING, GZIP);
    gzip_resp.set_body(b"compressible payload data");
    let _: Vec<u8> = gzip_resp.build();
    let mut gzip_into: Response = Response::default();
    gzip_into.set_header(CONTENT_ENCODING, GZIP);
    gzip_into.set_header(CONNECTION, CLOSE);
    gzip_into.set_header(CONTENT_TYPE, TEXT_PLAIN);
    gzip_into.set_header("x-fourteen-chr", "1");
    gzip_into.get_mut_headers().insert(
        "Content-Length".to_string(),
        VecDeque::from(["999".to_string()]),
    );
    gzip_into.set_body(b"compressible payload data");
    let mut gzip_out: Vec<u8> = Vec::new();
    gzip_into.build_into(&mut gzip_out);
    assert!(!gzip_out.is_empty());
    let mut unk_enc: Response = Response::default();
    unk_enc.set_header(CONTENT_ENCODING, "unknown-enc");
    unk_enc.set_body(b"raw");
    let _: Vec<u8> = unk_enc.build();
    let mut unk_enc_into: Response = Response::default();
    unk_enc_into.set_header(CONTENT_ENCODING, "unknown-enc");
    unk_enc_into.set_body(b"raw");
    let mut unk_out: Vec<u8> = Vec::new();
    unk_enc_into.build_into(&mut unk_out);
    assert!(unk_out.ends_with(b"raw"));
    let mut te_into: Response = Response::default();
    te_into.set_header(TRANSFER_ENCODING, CHUNKED);
    te_into.set_body(b"0\r\n\r\n");
    let mut te_out: Vec<u8> = Vec::new();
    te_into.build_into(&mut te_out);
    assert!(!te_out.is_empty());
    let mut sse_build: Response = Response::default();
    sse_build.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    sse_build.set_body(b"data: 1\n\n");
    let _: Vec<u8> = sse_build.build();
    let mut sse_into: Response = Response::default();
    sse_into.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    sse_into.set_body(b"data: 1\n\n");
    let mut sse_out: Vec<u8> = Vec::new();
    sse_into.build_into(&mut sse_out);
    assert!(!sse_out.is_empty());
    let mut head_body: Response = Response::default();
    head_body.set_body(b"abc");
    let _: Vec<u8> = head_body.build_head();
    let mut head_sse: Response = Response::default();
    head_sse.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    head_sse.set_body(b"abc");
    let _: Vec<u8> = head_sse.build_head();
    let mut head_gzip: Response = Response::default();
    head_gzip.set_header(CONTENT_ENCODING, GZIP);
    head_gzip.set_body(b"abc");
    let _: Vec<u8> = head_gzip.build_head();
    let mut head_into_body: Response = Response::default();
    head_into_body.set_header(TRANSFER_ENCODING, CHUNKED);
    head_into_body.set_header("x-seventeen-chars", "1");
    head_into_body.set_body(b"abc");
    let mut h_out: Vec<u8> = Vec::new();
    head_into_body.build_head_into(&mut h_out);
    assert!(!h_out.is_empty());
    let mut head_into_empty: Response = Response::default();
    head_into_empty.build_head_into(&mut h_out);
    let mut head_into_sse: Response = Response::default();
    head_into_sse.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    head_into_sse.set_body(b"abc");
    head_into_sse.build_head_into(&mut h_out);
    let mut head_into_gzip: Response = Response::default();
    head_into_gzip.set_header(CONTENT_ENCODING, GZIP);
    head_into_gzip.set_body(b"abc");
    head_into_gzip.build_head_into(&mut h_out);
    for version in [
        HttpVersion::Http2,
        HttpVersion::Http3,
        HttpVersion::Http1_0,
        HttpVersion::Unknown("HTTP/4.0".to_string()),
        HttpVersion::Unknown("BAD\r\n".to_string()),
    ] {
        let mut slow_v: Response = Response::default();
        slow_v.set_version(version);
        slow_v.set_header("x-slow", "1");
        let mut v_out: Vec<u8> = Vec::new();
        slow_v.build_into(&mut v_out);
        assert!(!v_out.is_empty());
    }
}
