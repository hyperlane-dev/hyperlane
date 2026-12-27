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
    let mut empty: Response = Response::default();
    empty.reset();
    assert!(empty.get_headers().is_empty());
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
    assert!(bad_cookie_resp.try_get_cookies().unwrap().is_empty());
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

#[test]
fn response_fast_paths_and_one_pass_headers_full_coverage() {
    let mut r_empty: Response = Response::default();
    let mut out_zero: Vec<u8> = Vec::new();
    r_empty.build_into(&mut out_zero);
    assert!(String::from_utf8_lossy(&out_zero).contains("content-length:0\r\n"));
    let mut r_small: Response = Response::default();
    r_small.set_body(b"hi");
    let mut out_small: Vec<u8> = Vec::with_capacity(256);
    r_small.build_into(&mut out_small);
    assert!(String::from_utf8_lossy(&out_small).contains("content-length:2\r\n"));
    let mut r_two: Response = Response::default();
    r_two.set_body(b"0123456789ab");
    let mut out_two: Vec<u8> = Vec::new();
    r_two.build_into(&mut out_two);
    assert!(String::from_utf8_lossy(&out_two).contains("content-length:12\r\n"));
    let mut r_big: Response = Response::default();
    r_big.set_body(vec![b'a'; 128]);
    let mut out_big: Vec<u8> = Vec::new();
    r_big.build_into(&mut out_big);
    assert!(String::from_utf8_lossy(&out_big).contains("content-length:128\r\n"));
    let mut r_h2: Response = Response::default();
    r_h2.set_version(HttpVersion::Http2)
        .set_body(b"0123456789ab");
    let mut out_h2: Vec<u8> = Vec::with_capacity(256);
    r_h2.build_into(&mut out_h2);
    assert!(String::from_utf8_lossy(&out_h2).starts_with("HTTP/2 200 OK\r\n"));
    let mut r_status: Response = Response::default();
    r_status.set_status_code(201).set_body(b"ok");
    let mut out_201: Vec<u8> = Vec::with_capacity(256);
    r_status.build_into(&mut out_201);
    assert!(String::from_utf8_lossy(&out_201).starts_with("HTTP/1.1 201 Created\r\n"));
    let mut r_headers: Response = Response::default();
    r_headers.set_header(CONNECTION, CLOSE);
    r_headers.set_header(CONTENT_TYPE, "application/json");
    r_headers.set_header(CONTENT_ENCODING, GZIP);
    r_headers.set_header("x-10-chars", "v1");
    r_headers.set_header("x-12-headers", "v2");
    r_headers.set_header("x-16-header-name", "v3");
    r_headers.set_header("x-17-header-names", "v4");
    r_headers.set_header("x-14-header-nm", "v".repeat(256));
    r_headers
        .get_mut_headers()
        .insert("x-empty".to_string(), VecDeque::new());
    r_headers.get_mut_headers().insert(
        "ab\x01".to_string(),
        VecDeque::from(["bad-short-key".to_string()]),
    );
    r_headers.get_mut_headers().insert(
        "abcd\x01".to_string(),
        VecDeque::from(["bad-tail-key".to_string()]),
    );
    r_headers.get_mut_headers().insert(
        "x-bad-val".to_string(),
        VecDeque::from(["ok\r\nbad".to_string()]),
    );
    r_headers.set_body(b"compressed-body-payload");
    let mut out_hdr: Vec<u8> = Vec::with_capacity(1);
    r_headers.build_into(&mut out_hdr);
    let hdr_text: String = String::from_utf8_lossy(&out_hdr).into_owned();
    assert!(hdr_text.contains("connection:close\r\n"));
    assert!(!hdr_text.contains("bad-short-key"));
    assert!(!hdr_text.contains("bad-tail-key"));
    assert!(!hdr_text.contains("x-bad-val"));
    let mut r_raw_cl: Response = Response::default();
    r_raw_cl.get_mut_headers().insert(
        CONTENT_LENGTH.to_string(),
        VecDeque::from(["99".to_string()]),
    );
    r_raw_cl.set_body(b"abc");
    let mut out_raw_cl: Vec<u8> = Vec::with_capacity(256);
    r_raw_cl.build_into(&mut out_raw_cl);
    assert!(String::from_utf8_lossy(&out_raw_cl).contains("content-length:3\r\n"));
    let mut r_sse_short: Response = Response::default();
    r_sse_short.set_header(CONTENT_TYPE, "text/plain");
    r_sse_short.set_body(b"a");
    let mut out_sse_short: Vec<u8> = Vec::with_capacity(256);
    r_sse_short.build_into(&mut out_sse_short);
    assert!(String::from_utf8_lossy(&out_sse_short).contains("content-length:1\r\n"));
    let mut r_batch: Response = Response::default();
    r_batch.set_headers_batch(&[
        ("x-a", "1"),
        ("x-a", "2"),
        ("bad key", "3"),
        ("content-length", "99"),
        ("x-fourteen-chr", "ok"),
        ("x-b", "bad\r\n"),
    ]);
    assert_eq!(r_batch.try_get_header_front("x-a").as_deref(), Some("2"));
    assert_eq!(
        r_batch.try_get_header_front("x-fourteen-chr").as_deref(),
        Some("ok")
    );
    assert!(!r_batch.has_header("content-length"));
    assert!(!r_batch.has_header("x-b"));
    r_batch.set_headers_batch(&[("x-a", "3"), ("x-c", "4")]);
    assert_eq!(r_batch.try_get_header_front("x-a").as_deref(), Some("3"));
    assert_eq!(r_batch.try_get_header_front("x-c").as_deref(), Some("4"));
    r_batch.clear_headers();
    r_batch.set_headers_batch(&[("x-a", "5"), ("x-fresh", "6")]);
    assert_eq!(r_batch.try_get_header_front("x-a").as_deref(), Some("5"));
    assert_eq!(
        r_batch.try_get_header_front("x-fresh").as_deref(),
        Some("6")
    );
    r_batch.remove_header("x-missing");
    r_batch.remove_header("x-fresh");
    assert!(!r_batch.has_header("x-fresh"));
    r_batch.remove_header_value("x-a", "5");
    assert!(!r_batch.has_header("x-a"));
    let mut r_tail_grow: Response = Response::default();
    r_tail_grow.set_header("x-grow", "1");
    r_tail_grow.set_body(vec![b'z'; 64]);
    let mut out_tight: Vec<u8> = Vec::with_capacity(32);
    r_tail_grow.build_into(&mut out_tight);
    assert!(out_tight.ends_with(&[b'z'; 64]));
    let mut r_unk_enc: Response = Response::default();
    r_unk_enc.set_header(CONTENT_ENCODING, "custom-unknown");
    r_unk_enc.set_body(b"raw");
    let mut out_unk: Vec<u8> = Vec::with_capacity(256);
    r_unk_enc.build_into(&mut out_unk);
    assert!(out_unk.ends_with(b"raw"));
    let mut r_empty_body_hdr: Response = Response::default();
    r_empty_body_hdr.set_header("x-empty-body", "1");
    let mut out_ebh: Vec<u8> = Vec::with_capacity(256);
    r_empty_body_hdr.build_into(&mut out_ebh);
    assert!(String::from_utf8_lossy(&out_ebh).contains("content-length:0\r\n"));
    let mut r_custom_phrase: Response = Response::default();
    r_custom_phrase.set_reason_phrase("Custom").set_body(b"ok");
    let mut out_cp: Vec<u8> = Vec::with_capacity(256);
    r_custom_phrase.build_into(&mut out_cp);
    assert!(String::from_utf8_lossy(&out_cp).starts_with("HTTP/1.1 200 Custom\r\n"));
    let mut r_big_hdr: Response = Response::default();
    r_big_hdr.set_header("x-big", "a".repeat(300));
    let mut out_bh: Vec<u8> = Vec::new();
    r_big_hdr.build_into(&mut out_bh);
    assert!(out_bh.len() > 300);
    let mut r_tail_overflow: Response = Response::default();
    r_tail_overflow.set_header("x-mid", "b".repeat(175));
    r_tail_overflow.set_body(b"0123456789012345678901234567890123456789");
    let mut out_to: Vec<u8> = Vec::new();
    r_tail_overflow.build_into(&mut out_to);
    assert!(out_to.ends_with(b"0123456789012345678901234567890123456789"));
    let mut r_cl_te_gz: Response = Response::default();
    r_cl_te_gz.get_mut_headers().insert(
        CONTENT_LENGTH.to_string(),
        VecDeque::from(["99".to_string()]),
    );
    r_cl_te_gz.set_header(TRANSFER_ENCODING, CHUNKED);
    r_cl_te_gz.set_header(CONTENT_ENCODING, GZIP);
    r_cl_te_gz.set_body(b"gzip-chunked-fallback");
    let mut out_cl_te_gz: Vec<u8> = Vec::new();
    r_cl_te_gz.build_into(&mut out_cl_te_gz);
    assert!(!String::from_utf8_lossy(&out_cl_te_gz).contains("content-length:99"));
    let mut r_cl_sse_unk: Response = Response::default();
    r_cl_sse_unk.get_mut_headers().insert(
        CONTENT_LENGTH.to_string(),
        VecDeque::from(["10".to_string()]),
    );
    r_cl_sse_unk.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    r_cl_sse_unk.set_header(CONTENT_ENCODING, "custom-unknown");
    r_cl_sse_unk.set_body(b"data: 1\n\n");
    let mut out_cl_sse: Vec<u8> = Vec::new();
    r_cl_sse_unk.build_into(&mut out_cl_sse);
    assert!(out_cl_sse.ends_with(b"data: 1\n\n"));
    let mut r_cl_sse_invalid: Response = Response::default();
    r_cl_sse_invalid.get_mut_headers().insert(
        CONTENT_LENGTH.to_string(),
        VecDeque::from(["10".to_string(), "bad\r\n".to_string()]),
    );
    r_cl_sse_invalid.get_mut_headers().insert(
        "x-fourteen-chr".to_string(),
        VecDeque::from(["1".to_string()]),
    );
    r_cl_sse_invalid.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    r_cl_sse_invalid.set_body(b"data: 2\n\n");
    let mut out_cl_sse_inv: Vec<u8> = Vec::new();
    r_cl_sse_invalid.build_into(&mut out_cl_sse_inv);
    assert!(String::from_utf8_lossy(&out_cl_sse_inv).contains("content-length:10\r\n"));
    let mut r_cl_sse_te: Response = Response::default();
    r_cl_sse_te.get_mut_headers().insert(
        CONTENT_LENGTH.to_string(),
        VecDeque::from(["10".to_string()]),
    );
    r_cl_sse_te.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    r_cl_sse_te.set_header(TRANSFER_ENCODING, CHUNKED);
    r_cl_sse_te.set_header("x-fourteen-chr", "1");
    let mut out_cl_sse_te: Vec<u8> = Vec::new();
    r_cl_sse_te.build_into(&mut out_cl_sse_te);
    assert!(!String::from_utf8_lossy(&out_cl_sse_te).contains("content-length:10"));
    let mut out_head_14: Vec<u8> = Vec::new();
    r_cl_sse_te.build_head_into(&mut out_head_14);
    assert!(String::from_utf8_lossy(&out_head_14).contains("x-fourteen-chr:1\r\n"));
}

#[test]
fn response_http3_fast_path_and_no_mutation_with_connection_header() {
    let mut r_h3: Response = Response::default();
    r_h3.set_version(HttpVersion::Http3);
    r_h3.set_body("hi");
    let out_h3: Vec<u8> = r_h3.build();
    assert_eq!(
        String::from_utf8_lossy(&out_h3),
        "HTTP/3 200 OK\r\ncontent-length:2\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\nhi"
    );
    let mut r_conn: Response = Response::default();
    r_conn.set_header(CONNECTION, CLOSE);
    r_conn.set_body("ok");
    let mut out_conn: Vec<u8> = Vec::new();
    r_conn.build_into(&mut out_conn);
    let rendered: String = String::from_utf8_lossy(&out_conn).into_owned();
    assert!(rendered.contains("connection:close\r\n"), "{rendered:?}");
    assert!(
        !rendered.contains("connection:keep-alive\r\n"),
        "{rendered:?}"
    );
    assert!(rendered.ends_with("\r\n\r\nok"), "{rendered:?}");
    let mut out_head: Vec<u8> = Vec::new();
    r_conn.build_head_into(&mut out_head);
    let rendered_head: String = String::from_utf8_lossy(&out_head).into_owned();
    assert!(
        rendered_head.contains("connection:close\r\n"),
        "{rendered_head:?}"
    );
    assert!(
        !rendered_head.contains("connection:keep-alive\r\n"),
        "{rendered_head:?}"
    );
    assert!(rendered_head.ends_with("\r\n\r\n"), "{rendered_head:?}");
}

#[test]
fn test_response_vectored_head() {
    let mut resp: Response = Response::default();
    resp.add_header("X-Test", "one").add_header("X-Test", "two");
    assert!(resp.has_header_ignore_ascii_case("X-Test"));
    assert!(resp.has_header_ignore_ascii_case("x-test"));
    assert!(!resp.has_header_ignore_ascii_case("x-absent"));
    let mut head_buf: Vec<u8> = Vec::new();
    let mut r_bodyless: Response = Response::default();
    r_bodyless.set_status_code(HttpStatus::NoContent.code());
    assert!(!r_bodyless.try_build_head_for_vectored(&mut head_buf));
    r_bodyless.set_status_code(HttpStatus::Continue.code());
    assert!(!r_bodyless.try_build_head_for_vectored(&mut head_buf));
    r_bodyless.set_status_code(HttpStatus::ResetContent.code());
    assert!(!r_bodyless.try_build_head_for_vectored(&mut head_buf));
    r_bodyless.set_status_code(HttpStatus::NotModified.code());
    assert!(!r_bodyless.try_build_head_for_vectored(&mut head_buf));
    let mut r_fast: Response = Response::default();
    r_fast.set_body(vec![b'a'; 3000]);
    assert!(r_fast.try_build_head_for_vectored(&mut head_buf));
    assert!(String::from_utf8_lossy(&head_buf).contains("content-length:3000\r\n"));
    let mut r_non_h1: Response = Response::default();
    r_non_h1
        .set_version(HttpVersion::Http2)
        .set_body(vec![b'b'; 3000]);
    head_buf.clear();
    assert!(r_non_h1.try_build_head_for_vectored(&mut head_buf));
    let mut r_custom_status: Response = Response::default();
    r_custom_status
        .set_status_code(HttpStatus::Created.code())
        .set_body(vec![b'c'; 3000]);
    head_buf.clear();
    assert!(r_custom_status.try_build_head_for_vectored(&mut head_buf));
    let mut r_custom_phrase: Response = Response::default();
    r_custom_phrase
        .set_reason_phrase("Fine")
        .set_body(vec![b'd'; 3000]);
    head_buf.clear();
    assert!(r_custom_phrase.try_build_head_for_vectored(&mut head_buf));
    let mut r_gzip: Response = Response::default();
    r_gzip
        .set_header(CONTENT_ENCODING, GZIP)
        .set_body(vec![b'e'; 3000]);
    head_buf.clear();
    assert!(!r_gzip.try_build_head_for_vectored(&mut head_buf));
}

#[test]
fn response_pool_key_reuse_and_identical_value_fast_path() {
    let mut resp: Response = Response::default();
    resp.set_body(b"hello");
    let first_wire: Vec<u8> = resp.build();
    assert!(first_wire.ends_with(b"hello"));
    resp.reset();
    resp.set_body(b"hello");
    let second_wire: Vec<u8> = resp.build();
    assert_eq!(first_wire, second_wire);
    resp.set_header(CONTENT_TYPE, "text/html; charset=utf-8");
    resp.set_header(CONTENT_TYPE, "application/json");
    resp.add_header("x-multi", "v1");
    resp.add_header("x-multi", "v2");
    resp.set_header("x-multi", "v1");
    assert_eq!(resp.try_get_header_front("x-multi").as_deref(), Some("v1"));
    resp.add_header("x-multi", "v2");
    resp.set_header("x-multi", "v3");
    assert_eq!(resp.try_get_header_front("x-multi").as_deref(), Some("v3"));
    resp.set_header("x-long.header!name-0123", "ok");
    assert_eq!(
        resp.try_get_header_front("x-long.header!name-0123")
            .as_deref(),
        Some("ok")
    );
    let mut te_cl: Response = Response::default();
    te_cl.set_header(TRANSFER_ENCODING, CHUNKED);
    let mut cl_vals: VecDeque<String> = VecDeque::new();
    cl_vals.push_back("5".to_owned());
    te_cl
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), cl_vals);
    te_cl.set_body(b"hello");
    let te_wire: Vec<u8> = te_cl.build();
    assert!(String::from_utf8_lossy(&te_wire).contains("transfer-encoding:chunked"));
    assert!(!te_cl.has_header(CONTENT_LENGTH));
    let mut head_h2: Response = Response::default();
    head_h2.set_version(HttpVersion::Http2);
    head_h2.set_header(CONTENT_TYPE, TEXT_PLAIN);
    let h2_head: Vec<u8> = head_h2.build_head();
    assert!(h2_head.starts_with(b"HTTP/2 200 OK\r\n"));
    let mut head_h3: Response = Response::default();
    head_h3.set_version(HttpVersion::Http3);
    head_h3.set_header(CONTENT_TYPE, TEXT_PLAIN);
    let h3_head: Vec<u8> = head_h3.build_head();
    assert!(h3_head.starts_with(b"HTTP/3 200 OK\r\n"));
    let mut head_bad_ver: Response = Response::default();
    head_bad_ver.set_version(HttpVersion::Unknown("HTTP/1.1\r\nBad".to_owned()));
    head_bad_ver.set_status_code(HttpStatus::NotFound.code());
    head_bad_ver
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    let mut bad_val: VecDeque<String> = VecDeque::new();
    bad_val.push_back("bad\r\nval".to_owned());
    head_bad_ver
        .get_mut_headers()
        .insert("bad name".to_owned(), bad_val.clone());
    head_bad_ver
        .get_mut_headers()
        .insert("x-bad-val".to_owned(), bad_val);
    head_bad_ver.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    head_bad_ver.set_header(CONTENT_ENCODING, GZIP);
    let bad_ver_head: Vec<u8> = head_bad_ver.build_head();
    assert!(bad_ver_head.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    let mut head_valid_unknown: Response = Response::default();
    head_valid_unknown.set_version(HttpVersion::Unknown("HTTP/1.2".to_owned()));
    head_valid_unknown.set_header("x-ten-char", "1");
    head_valid_unknown.set_header("x-twelve-chr", "1");
    head_valid_unknown.set_header("x-sixteen-chars1", "1");
    let valid_unknown_head: Vec<u8> = head_valid_unknown.build_head();
    assert!(valid_unknown_head.starts_with(b"HTTP/1.2 200 OK\r\n"));
    let mut all_defaults_present: Response = Response::default();
    all_defaults_present.set_header(CONNECTION, KEEP_ALIVE);
    all_defaults_present.set_header(CONTENT_TYPE, TEXT_PLAIN);
    let mut preset_cl: VecDeque<String> = VecDeque::new();
    preset_cl.push_back("1".to_owned());
    all_defaults_present
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), preset_cl);
    all_defaults_present.set_body(b"hello world");
    let built_all: Vec<u8> = all_defaults_present.build();
    assert!(built_all.ends_with(b"\r\n\r\nhello world"));
    assert_eq!(
        all_defaults_present
            .try_get_header_front(CONTENT_LENGTH)
            .as_deref(),
        Some("11")
    );
    let mut no_default_insert: Response = Response::default();
    no_default_insert.set_header(CONNECTION, KEEP_ALIVE);
    no_default_insert.set_header(CONTENT_TYPE, TEXT_PLAIN);
    no_default_insert.set_header(TRANSFER_ENCODING, CHUNKED);
    no_default_insert.set_body(b"5\r\nhello\r\n0\r\n\r\n");
    let built_no_insert: Vec<u8> = no_default_insert.build();
    assert!(String::from_utf8_lossy(&built_no_insert).contains("transfer-encoding:chunked"));
    let mut non_ok_resp: Response = Response::default();
    non_ok_resp.set_status_code(HttpStatus::Created.code());
    non_ok_resp.set_reason_phrase(HttpStatus::phrase(HttpStatus::Created.code()));
    non_ok_resp.set_header("x-id", "1");
    non_ok_resp.set_body(b"ok");
    let built_non_ok: Vec<u8> = non_ok_resp.build();
    assert!(built_non_ok.starts_with(b"HTTP/1.1 201 Created\r\n"));
    let mut cookie_resp: Response = Response::default();
    cookie_resp.add_header(SET_COOKIE, "sid=abc123; Path=/");
    cookie_resp.add_header(SET_COOKIE, "bad_ctl=abc\x01def; Path=/");
    cookie_resp.add_header(SET_COOKIE, "no_equals_segment");
    assert_eq!(cookie_resp.try_get_cookie("sid").as_deref(), Some("abc123"));
    assert_eq!(cookie_resp.try_get_cookie("bad_ctl"), None);
    assert_eq!(cookie_resp.try_get_cookie("missing"), None);

    let mut overflow_resp: Response = Response::default();
    overflow_resp.set_body(b"payload");
    for idx in 0..36usize {
        overflow_resp.set_header(format!("x-hdr-{idx:02}"), format!("val-{idx}"));
    }
    overflow_resp
        .get_mut_headers()
        .insert("bad name".to_owned(), VecDeque::from(["ok".to_owned()]));
    overflow_resp
        .get_mut_headers()
        .insert("x-empty-vals".to_owned(), VecDeque::new());
    overflow_resp.get_mut_headers().insert(
        "x-bad-val".to_owned(),
        VecDeque::from(["a\r\nb".to_owned()]),
    );
    let mut overflow_buf: Vec<u8> = Vec::new();
    overflow_resp.build_into(&mut overflow_buf);
    assert!(overflow_buf.ends_with(b"\r\n\r\npayload"));
    let mut overflow_head: Vec<u8> = Vec::new();
    overflow_resp.build_head_into(&mut overflow_head);
    assert!(overflow_head.ends_with(b"\r\n\r\n"));
    let mut sse_overflow: Response = Response::default();
    sse_overflow.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    sse_overflow.set_header(CONNECTION, KEEP_ALIVE);
    sse_overflow.set_header(CONTENT_ENCODING, "gzip");
    for idx in 0..34usize {
        sse_overflow.set_header(format!("x-sse-{idx:02}"), "v");
    }
    sse_overflow
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["9".to_owned()]));
    let mut sse_buf: Vec<u8> = Vec::new();
    sse_overflow.build_into(&mut sse_buf);
    assert!(String::from_utf8_lossy(&sse_buf).contains("content-length:9\r\n"));
    let mut head_custom_ver: Response = Response::default();
    head_custom_ver.set_version(HttpVersion::Unknown("bad ver".to_owned()));
    head_custom_ver.set_status_code(HttpStatus::Created.code());
    head_custom_ver.set_reason_phrase("Created");
    head_custom_ver.set_header(CONTENT_TYPE, TEXT_EVENT_STREAM);
    head_custom_ver.set_header(CONNECTION, KEEP_ALIVE);
    head_custom_ver.set_header(CONTENT_ENCODING, "identity");
    let mut head_ver_buf: Vec<u8> = Vec::new();
    head_custom_ver.build_head_into(&mut head_ver_buf);
    assert!(head_ver_buf.starts_with(b"HTTP/1.1 201 Created\r\n"));
    let mut head_h2: Response = Response::default();
    head_h2.set_version(HttpVersion::Http2);
    head_h2.set_header("x-k", "v");
    let mut head_h2_buf: Vec<u8> = Vec::new();
    head_h2.build_head_into(&mut head_h2_buf);
    assert!(head_h2_buf.starts_with(b"HTTP/2 200 OK\r\n"));
    let mut head_h3: Response = Response::default();
    head_h3.set_version(HttpVersion::Http3);
    head_h3.set_header("x-k", "v");
    let mut head_h3_buf: Vec<u8> = Vec::new();
    head_h3.build_head_into(&mut head_h3_buf);
    assert!(head_h3_buf.starts_with(b"HTTP/3 200 OK\r\n"));
    let mut head_reset: Response = Response::default();
    head_reset.set_status_code(HttpStatus::ResetContent.code());
    head_reset.set_reason_phrase("Reset Content");
    let mut head_reset_buf: Vec<u8> = Vec::new();
    head_reset.build_head_into(&mut head_reset_buf);
    assert!(String::from_utf8_lossy(&head_reset_buf).contains("content-length:0\r\n"));
    let mut head_valid_into: Response = Response::default();
    head_valid_into.set_version(HttpVersion::Unknown("HTTP/1.2".to_owned()));
    head_valid_into.set_header("x-ten-char", "1");
    head_valid_into.set_header("x-twelve-chr", "1");
    head_valid_into.set_header(CONTENT_TYPE, "text/css");
    head_valid_into.set_header("x-sixteen-chars1", "1");
    let mut head_valid_buf: Vec<u8> = Vec::new();
    head_valid_into.build_head_into(&mut head_valid_buf);
    assert!(head_valid_buf.starts_with(b"HTTP/1.2 200 OK\r\n"));
}
