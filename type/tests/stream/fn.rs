use super::*;

#[test]
fn header_entry_pool_discards_oversized_retained_allocations() {
    while take_header_entry().is_some() {}
    let oversized: usize = MAX_POOLED_HEADER_STRING_CAPACITY + 1;
    return_header_entry((String::with_capacity(oversized), VecDeque::new()));
    assert!(take_header_entry().is_none());
    return_header_entry((
        String::new(),
        VecDeque::from([String::with_capacity(oversized)]),
    ));
    assert!(take_header_entry().is_none());
    return_header_entry((
        String::new(),
        VecDeque::with_capacity(MAX_POOLED_HEADER_VALUE_CAPACITY + 1),
    ));
    assert!(take_header_entry().is_none());
    return_header_entry((
        String::from("small"),
        VecDeque::from([String::from("value")]),
    ));
    let (name, values): (String, VecDeque<String>) = take_header_entry().unwrap();
    assert_eq!(name, "small");
    assert_eq!(values, VecDeque::from([String::from("value")]));
}

#[tokio::test]
async fn http1_chunked_decodes_binary_and_preserves_the_next_request() {
    let raw: &[u8] = b"POST /upload HTTP/1.1\r\nHost: localhost\r\n\
        Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n\
        4;note=\"a;b\"\r\n\0\xff\r\n\r\n\
        A\r\n0123456789\r\n\
        0\r\nX-Checksum: sample\r\n\r\n\
        GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client.write_all(raw).await.unwrap();
    client.shutdown().await.unwrap();
    let mut config: RequestConfig = RequestConfig::default();
    config.set_buffer_size(16);
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);

    let request: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(request.get_path(), "/upload");
    assert_eq!(request.get_body(), b"\0\xff\r\n0123456789");
    assert_eq!(request.get_header_front(CONTENT_LENGTH), "14");
    assert!(!request.has_header(TRANSFER_ENCODING));
    assert!(!request.has_header("trailer"));
    assert!(!request.has_header("x-checksum"));

    let next: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(next.get_path(), "/next");
    assert_eq!(*next.get_method(), Method::Get);
    assert!(next.get_body().is_empty());
}

#[tokio::test]
async fn http1_chunked_enforces_the_cumulative_decoded_body_limit() {
    let raw: &[u8] = b"POST /upload HTTP/1.1\r\nHost: localhost\r\n\
        Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n";
    for max_body_size in [6_usize, 5] {
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw).await.unwrap();
        client.shutdown().await.unwrap();
        let mut config: RequestConfig = RequestConfig::default();
        config.set_max_body_size(max_body_size);
        let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
        let result: Result<Request, RequestError> = stream.try_get_http_request().await;
        if max_body_size == 6 {
            assert_eq!(result.unwrap().get_body(), b"abcdef");
        } else {
            assert_eq!(
                result.unwrap_err().get_http_status(),
                HttpStatus::PayloadTooLarge
            );
        }
    }
}

#[tokio::test]
async fn http1_expect_omits_interim_when_continue_does_not_apply() {
    const BODY: [u8; 128] = [b'x'; 128];
    let cases: [(&str, &str, &[u8], usize); 4] = [
        (HTTP_VERSION_1_1, CONTINUE_EXPECT, &[], 64),
        (HTTP_VERSION_1_1, CONTINUE_EXPECT, &BODY, 4096),
        (HTTP_VERSION_1_0, CONTINUE_EXPECT, &BODY, 64),
        (
            HTTP_VERSION_1_1,
            "extension=\"value, 100-continue, end\"",
            &BODY,
            64,
        ),
    ];
    for (version, expectation, body, buffer_size) in cases {
        let head: String = format!(
            "POST / {version}{HTTP_BR}{HOST}: localhost{HTTP_BR}{EXPECT}: {expectation}{HTTP_BR}{CONTENT_LENGTH}: {}{HTTP_DOUBLE_BR}",
            body.len(),
        );
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        let mut config: RequestConfig = RequestConfig::default();
        config.set_buffer_size(buffer_size);
        let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
        let request: Request = stream.try_get_http_request().await.unwrap();
        drop(stream);
        let mut interim: Vec<u8> = Vec::new();
        let read: usize = client.read_to_end(&mut interim).await.unwrap();
        assert_eq!(request.get_body(), body);
        assert_eq!(read, 0, "{version}: {expectation}");
    }
}

#[tokio::test]
async fn conditional_match_reads_mixed_case_repeated_fields_from_wire() {
    for (headers, expected) in [
        (
            "If-None-Match: \"other\"\r\niF-nOnE-mAtCh: W/\"asset,revision\"\r\n",
            true,
        ),
        ("IF-NONE-MATCH: \t*\t\r\n", true),
        ("If-None-Match: \"asset,revision\", invalid\r\n", false),
        (
            "If-None-Match: \"asset,revision\"\r\nIf-None-Match: invalid\r\n",
            false,
        ),
        (
            "If-None-Match: \"asset,revision\"\r\nIf-None-Match: *\r\n",
            false,
        ),
        ("If-None-Match: \"Asset,revision\"\r\n", false),
        ("", false),
    ] {
        let raw: String = format!("GET /asset HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        let request: Request = stream.try_get_http_request().await.unwrap();
        assert_eq!(
            request.matches_if_none_match("\"asset,revision\""),
            expected,
            "{headers:?}"
        );
    }
}

#[tokio::test]
async fn conditional_match_does_not_leak_across_keepalive_requests() {
    let raw: &[u8] = b"GET /asset HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: W/\"revision\"\r\n\r\nGET /asset HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client.write_all(raw).await.unwrap();
    client.shutdown().await.unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let first: Request = stream.try_get_http_request().await.unwrap();
    assert!(first.matches_if_none_match("\"revision\""));
    let second: Request = stream.try_get_http_request().await.unwrap();
    assert!(!second.matches_if_none_match("\"revision\""));
}

#[tokio::test]
async fn http1_rejects_unsupported_or_invalid_transfer_codings() {
    let cases: [(&str, HttpStatus); 5] = [
        ("transfer-encoding: identity\r\n", HttpStatus::BadRequest),
        (
            "TRANSFER-ENCODING: gzip, chunked\r\n",
            HttpStatus::NotImplemented,
        ),
        ("Transfer-Encoding: \r\n", HttpStatus::BadRequest),
        (
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
            HttpStatus::BadRequest,
        ),
        (
            "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
            HttpStatus::BadRequest,
        ),
    ];
    for (headers, expected) in cases {
        let raw: String = format!("POST / HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(status)) if status == expected
            ),
            "unexpected transfer coding result for {headers:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_duplicate_content_length() {
    for headers in [
        "Content-Length: 5\r\nContent-Length: 5\r\n",
        "Content-Length: 0\r\ncontent-length: 5\r\n",
        "content-length: 5\r\nCONTENT-LENGTH: 0\r\n",
        "Content-Length: 0\r\nContent-Length: 0\r\n",
    ] {
        let raw: String = format!("POST / HTTP/1.1\r\nHost: localhost\r\n{headers}\r\nhello");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::InvalidContentLength(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_content_length_list() {
    for value in ["5, 5", "5,5", "0,0", "5, 0"] {
        let raw: String =
            format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {value}\r\n\r\nhello");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::InvalidContentLength(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_non_decimal_content_length() {
    for value in ["5x", "+5", "-5", "0x5", "", "5 5", "5\t5", "５", "٥"] {
        let raw: String =
            format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {value}\r\n\r\nhello");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::InvalidContentLength(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_folded_headers() {
    for folded in [
        " continuation",
        "\tcontinuation",
        " Content-Length: 0",
        "\tTransfer-Encoding: chunked",
        " ",
        "\t",
    ] {
        let raw: String =
            format!("POST / HTTP/1.1\r\nHost: localhost\r\nX-Test: value\r\n{folded}\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_whitespace_before_colon() {
    for header in [
        "Foo : bar",
        "Foo\t: bar",
        "Host : localhost",
        "Content-Length : 0",
        "Transfer-Encoding : chunked",
    ] {
        let raw: String = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{header}\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_control_bytes_in_header_values() {
    for control in (0_u8..=31).chain([127]) {
        if control == b'\t' {
            continue;
        }
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        let mut raw: Vec<u8> = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: before".to_vec();
        raw.push(control);
        raw.extend_from_slice(b"after\r\n\r\n");
        client.write_all(&raw).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted control byte {control}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_control_bytes_at_value_edges() {
    for value in [
        "\x0bvalue",
        "value\x0b",
        "\x0cvalue",
        "value\x0c",
        "value\r",
        "\0",
    ] {
        let raw: String = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: {value}\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_duplicate_host() {
    for headers in [
        "Host: localhost\r\nHost: localhost\r\n",
        "Host: localhost\r\nhost: attacker.test\r\n",
        "HOST: \r\nhOsT: attacker.test\r\n",
    ] {
        let raw: String = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_http_1_1_without_host() {
    for headers in ["", "X-Test: value\r\n", "Content-Length: 0\r\n"] {
        let raw: String = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_request_line_field_count() {
    for line in [
        "GET / HTTP/1.1 EXTRA",
        "GET / HTTP/1.1 EXTRA MORE",
        "GET /",
        "GET",
        "",
    ] {
        let raw: String = format!("{line}\r\nHost: localhost\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRequestPartsInsufficient(
                    HttpStatus::BadRequest
                ))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_unknown_version() {
    for version in ["HTTP/9.9", "HTTP/abc", "HTTP/1.2"] {
        let raw: String = format!("GET / {version}\r\nHost: localhost\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRequestPartsInsufficient(
                    HttpStatus::BadRequest
                ))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_content_length_overflow() {
    for value in [
        "18446744073709551616",
        "9999999999999999999999999999999999999999",
    ] {
        let raw: String =
            format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {value}\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::InvalidContentLength(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_rejects_malformed_header_name() {
    for header in [
        "No-Colon",
        ": value",
        "Bad(Name): value",
        "Bad\x7fName: value",
    ] {
        let raw: String = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{header}\r\n\r\n");
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(
            matches!(
                stream.try_get_http_request().await,
                Err(RequestError::HttpRead(HttpStatus::BadRequest))
            ),
            "accepted invalid request: {raw:?}"
        );
    }
}

#[tokio::test]
async fn test_http_request_accepts_http_1_0_without_host() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client
        .write_all(b"GET /legacy HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let request: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(*request.get_version(), HttpVersion::Http1_0);
    assert_eq!(request.get_path(), "/legacy");
    assert!(request.get_host().is_empty());
}

#[tokio::test]
async fn test_http_request_preserves_known_and_unknown_methods_on_keep_alive() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client
        .write_all(b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nCUSTOM /two HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut request: Request = Request::default();
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_method(), &Method::Get);
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_method(), &Method::Unknown("CUSTOM".to_owned()));
}

#[tokio::test]
async fn test_http_request_accepts_decimal_content_length_with_optional_whitespace() {
    for value in ["5 ", "\t0005\t "] {
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        let raw: String = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {value}\r\n\r\nhelloGET /next HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        let first: Request = stream.try_get_http_request().await.unwrap();
        assert_eq!(first.get_body(), b"hello");
        let second: Request = stream.try_get_http_request().await.unwrap();
        assert_eq!(second.get_path(), "/next");
        assert!(second.get_body().is_empty());
    }
}

#[tokio::test]
async fn test_http_request_preserves_repeated_non_framing_headers_and_tabs() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: before\tafter\r\nSet-Cookie: one=1\r\nSet-Cookie: two=2\r\n\r\n").await.unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let request: Request = stream.try_get_http_request().await.unwrap();
    let values: &VecDeque<String> = request.get_headers().get("set-cookie").unwrap();
    assert_eq!(values.len(), 2);
    assert_eq!(values.front().unwrap(), "one=1");
    assert_eq!(values.back().unwrap(), "two=2");
    assert_eq!(
        request
            .get_headers()
            .get("x-test")
            .unwrap()
            .front()
            .unwrap(),
        "before\tafter"
    );
}

#[tokio::test]
async fn test_http_request_requires_host_after_http_1_0_pipeline() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client
        .write_all(b"GET /legacy HTTP/1.0\r\n\r\nGET /new HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut request: Request = Request::default();
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(*request.get_version(), HttpVersion::Http1_0);
    assert!(matches!(
        stream.try_fill_http_request(&mut request).await,
        Err(RequestError::HttpRead(HttpStatus::BadRequest))
    ));
}

#[tokio::test]
async fn test_http_request_allows_http_1_0_after_http_1_1_pipeline() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client
        .write_all(b"GET /new HTTP/1.1\r\nHost: localhost\r\n\r\nGET /legacy HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut request: Request = Request::default();
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(*request.get_version(), HttpVersion::Http1_1);
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(*request.get_version(), HttpVersion::Http1_0);
    assert!(request.get_host().is_empty());
}

#[tokio::test]
async fn test_http_request_rejects_missing_host_after_keep_alive() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    client
        .write_all(b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut request: Request = Request::default();
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_host(), "localhost");
    assert!(matches!(
        stream.try_fill_http_request(&mut request).await,
        Err(RequestError::HttpRead(HttpStatus::BadRequest))
    ));
}

#[tokio::test]
async fn test_http_request_rejects_unterminated_header_section() {
    for raw in [
        b"GET / HTTP/1.1\r\nHost: localhost\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: localhost".as_slice(),
    ] {
        let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
        client.write_all(raw).await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream: Stream =
            Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
        assert!(matches!(
            stream.try_get_http_request().await,
            Err(RequestError::HttpRead(HttpStatus::BadRequest))
        ));
    }
}

#[test]
fn test_socket_host_type_alias() {
    let socket_host: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(socket_host.is_ipv4());
    let socket_host_v6: IpAddr = "::1".parse().unwrap();
    assert!(socket_host_v6.is_ipv6());
}

#[test]
fn test_socket_port_type_alias() {
    let socket_port: u16 = 8080;
    assert_eq!(socket_port, 8080_u16);
}

#[tokio::test]
async fn test_from_transport_wraps_duplex_as_transport() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(64);
    let config: RequestConfig = RequestConfig::default();
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    assert!(!stream.get_closed());
    assert!(stream.is_keep_alive(true));
    assert!(!stream.is_keep_alive(false));
    let sent: Vec<u8> = b"ping".to_vec();
    assert!(stream.try_send(&sent).await.is_ok());
    assert!(stream.try_flush().await.is_ok());
    let mut received: Vec<u8> = vec![0_u8; 4];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, b"ping".to_vec());
}

#[tokio::test]
async fn test_from_transport_reads_http_request_over_duplex() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let raw: Vec<u8> = b"GET /trans HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
    client.write_all(&raw).await.unwrap();
    let config: RequestConfig = RequestConfig::default();
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    let request: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(*request.get_method(), Method::Get);
    assert_eq!(*request.get_path(), "/trans");
    assert_eq!(*request.get_version(), HttpVersion::Http1_1);
    assert_eq!(*request.get_host(), "localhost");
    assert!(request.get_body().is_empty());
}

#[tokio::test]
async fn test_from_transport_send_list_over_duplex() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(64);
    let config: RequestConfig = RequestConfig::default();
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    let parts: Vec<&[u8]> = vec![b"HTTP/1.1 200 OK\r\n", b"Content-Length: 0\r\n\r\n"];
    assert!(stream.try_send_list(parts).await.is_ok());
    assert!(stream.try_flush().await.is_ok());
    let mut received: Vec<u8> = vec![0_u8; 38];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(&received[..4], b"HTTP");
    assert_eq!(&received[36..], b"\r\n");
}

#[tokio::test]
async fn test_from_transport_closed_rejects_writes() {
    let (_client, server): (DuplexStream, DuplexStream) = duplex(64);
    let config: RequestConfig = RequestConfig::default();
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, true);
    assert!(stream.get_closed());
    assert!(!stream.is_keep_alive(true));
    assert!(stream.try_send(b"nope").await.is_err());
    assert!(stream.try_send_list(vec![b"nope"]).await.is_err());
    assert!(stream.try_flush().await.is_err());
    assert!(stream.try_get_http_request().await.is_err());
}

#[tokio::test]
async fn test_from_transport_transport_without_socket_address_reports_error() {
    let (_client, server): (DuplexStream, DuplexStream) = duplex(64);
    let config: RequestConfig = RequestConfig::default();
    let stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    assert!(stream.get_peer_addr().is_err());
    assert!(stream.get_local_addr().is_err());
    assert!(stream.get_stream().peer_addr().is_err());
    assert!(stream.get_stream().local_addr().is_err());
}

#[tokio::test]
async fn test_new_tcp_stream_reports_peer_and_local_address() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(bound).await.unwrap();
    let (server, peer): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    assert_ne!(peer, bound);
    let config: RequestConfig = RequestConfig::default();
    let stream: Stream = Stream::new(server, config, false);
    assert_eq!(stream.get_peer_addr().unwrap(), peer);
    assert_eq!(stream.get_local_addr().unwrap(), bound);
    assert_eq!(stream.get_stream().peer_addr().unwrap(), peer);
    drop(client);
}

#[tokio::test]
async fn test_new_tcp_stream_parses_request_over_socket() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound: SocketAddr = listener.local_addr().unwrap();
    let mut client: TcpStream = TcpStream::connect(bound).await.unwrap();
    let (server, peer): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let raw: Vec<u8> =
        b"POST /tcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody".to_vec();
    client.write_all(&raw).await.unwrap();
    let config: RequestConfig = RequestConfig::default();
    let mut stream: Stream = Stream::new(server, config, false);
    let request: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(*request.get_method(), Method::Post);
    assert_eq!(*request.get_path(), "/tcp");
    assert_eq!(request.get_body(), b"body");
    assert_eq!(stream.get_peer_addr().unwrap(), peer);
    assert_eq!(stream.get_local_addr().unwrap(), bound);
    let response: Vec<u8> = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    assert!(stream.try_send(&response).await.is_ok());
    assert!(stream.try_flush().await.is_ok());
    let mut echoed: Vec<u8> = vec![0_u8; 38];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed[..4], b"HTTP");
}

#[tokio::test]
async fn test_from_transport_keeps_pipelined_request_in_leftover() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(2048);
    let first: Vec<u8> = b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
    let second: Vec<u8> = b"GET /two HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
    client.write_all(&[first, second].concat()).await.unwrap();
    let config: RequestConfig = RequestConfig::default();
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    let one: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(*one.get_path(), "/one");
    let two: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(*two.get_path(), "/two");
}

#[tokio::test]
async fn test_pipeline_reuses_read_ahead_allocation() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    let raw: &[u8] = b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\n\r\nGET /three HTTP/1.1\r\nHost: localhost\r\n\r\n";
    client.write_all(raw).await.unwrap();
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut request: Request = Request::default();
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_path(), "/one");
    let allocation: *const u8 = stream.get_leftover().as_ptr();
    let first_start: usize = stream.get_leftover_start();
    assert!(first_start > 0);
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_path(), "/two");
    assert_eq!(stream.get_leftover().as_ptr(), allocation);
    assert!(stream.get_leftover_start() > first_start);
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_path(), "/three");
    assert!(stream.get_leftover().is_empty());
    assert_eq!(stream.get_leftover_start(), 0);
    assert_eq!(stream.get_leftover_end(), 0);
}

#[tokio::test]
async fn test_pipeline_spans_small_buffers_and_preserves_binary_bodies() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(32768);
    let body: Vec<u8> = (0..=255).collect();
    let mut raw: Vec<u8> = Vec::new();
    for index in 0..32 {
        raw.extend_from_slice(
            format!(
                "POST /item/{index} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        raw.extend_from_slice(&body);
    }
    client.write_all(&raw).await.unwrap();
    let mut config: RequestConfig = RequestConfig::default();
    config.set_buffer_size(64);
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    let mut request: Request = Request::default();
    for index in 0..32 {
        stream.try_fill_http_request(&mut request).await.unwrap();
        assert_eq!(request.get_path(), &format!("/item/{index}"));
        assert_eq!(request.get_body(), &body);
        assert_eq!(*request.get_method(), Method::Post);
    }
}

#[tokio::test]
async fn test_fragmented_pipeline_resumes_after_pending() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(32);
    let writer: JoinHandle<()> = spawn(async move {
        let raw: &[u8] = b"POST /one HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\none\xff\0\nGET /two HTTP/1.1\r\nHost: localhost\r\n\r\n";
        for chunk in raw.chunks(7) {
            client.write_all(chunk).await.unwrap();
            yield_now().await;
        }
    });
    let mut config: RequestConfig = RequestConfig::default();
    config.set_buffer_size(16);
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    let mut request: Request = Request::default();
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_path(), "/one");
    assert_eq!(request.get_body(), b"one\xff\0\n");
    stream.try_fill_http_request(&mut request).await.unwrap();
    assert_eq!(request.get_path(), "/two");
    assert!(request.get_body().is_empty());
    writer.await.unwrap();
}

#[tokio::test]
async fn test_idle_reader_resumes_after_buffer_is_recycled() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(128);
    let writer: JoinHandle<()> = spawn(async move {
        sleep(Duration::from_millis(10)).await;
        client
            .write_all(b"GET /wake HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
    });
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let request: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(request.get_path(), "/wake");
    writer.await.unwrap();
}

#[tokio::test]
async fn test_partial_header_still_obeys_read_timeout() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(128);
    client
        .write_all(b"GET /timeout HTTP/1.1\r\nHo")
        .await
        .unwrap();
    let mut config: RequestConfig = RequestConfig::default();
    config.set_read_timeout_ms(10);
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    assert!(stream.try_get_http_request().await.is_err());
}

#[tokio::test]
async fn test_truncated_body_is_rejected_after_buffer_is_drained() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(128);
    client
        .write_all(b"POST /short HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16\r\n\r\nshort")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut config: RequestConfig = RequestConfig::default();
    config.set_buffer_size(16);
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), config, false);
    assert!(stream.try_get_http_request().await.is_err());
}

#[test]
fn read_buffer_pool_reuses_owned_storage() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let buffer: Vec<u8> = take_read_buffer(128);
    let address: *const u8 = buffer.as_ptr();
    return_read_buffer(buffer);
    let reused: Vec<u8> = take_read_buffer(128);
    assert_eq!(reused.as_ptr(), address);
    assert_eq!(reused.len(), 128);
    return_read_buffer(reused);
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
}

#[test]
fn read_buffer_pool_grows_small_storage_to_the_requested_length() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    return_read_buffer(vec![0; 8]);
    let buffer: Vec<u8> = take_read_buffer(256);
    assert_eq!(buffer.len(), 256);
    assert!(buffer.iter().all(|byte: &u8| *byte == 0));
}

#[test]
fn read_buffer_pool_drops_empty_transfer_sentinels() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    return_read_buffer(Vec::new());
    assert_eq!(
        READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        0
    );
}

#[test]
fn read_buffer_pool_rejects_large_capacity_even_when_length_is_small() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let mut buffer: Vec<u8> = Vec::with_capacity(1024 * 1024);
    buffer.push(0);
    return_read_buffer(buffer);
    assert_eq!(
        READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        0
    );
}

#[test]
fn read_buffer_pool_enforces_its_entry_limit() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    for _ in 0..MAX_POOLED_READ_BUFFERS + 8 {
        return_read_buffer(vec![0; 8]);
    }
    assert_eq!(
        READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        MAX_POOLED_READ_BUFFERS
    );
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
}

#[tokio::test]
async fn pooled_reader_returns_drained_storage_while_pending_then_resumes() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(128);
    let mut transport: Box<dyn Transport> = Box::new(TestTransport::new(server));
    let mut reader: PooledReader<'_> = PooledReader::new(&mut transport, Vec::new(), 128);
    for _ in 0..2 {
        let pending: bool = poll_fn(|cx: &mut Context<'_>| {
            Poll::Ready(Pin::new(&mut reader).poll_fill_buf(cx).is_pending())
        })
        .await;
        assert!(pending);
        assert_eq!(
            READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
            1
        );
    }
    client.write_all(b"ready").await.unwrap();
    assert_eq!(reader.fill_buf().await.unwrap(), b"ready");
    Pin::new(&mut reader).consume(5);
    drop(reader);
    assert_eq!(
        READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        1
    );
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
}

#[test]
fn header_entry_pool_preserves_duplicate_value_order() {
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    let values: VecDeque<String> = VecDeque::from(["first".to_owned(), "second".to_owned()]);
    return_header_entry(("x-value".to_owned(), values.clone()));
    assert_eq!(take_header_entry(), Some(("x-value".to_owned(), values)));
    assert!(take_header_entry().is_none());
}

#[tokio::test]
async fn websocket_discards_fragment_state_after_close_error() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut fragment: Vec<u8> = WebSocketFrame::create_frame_list(b"discarded").concat();
    fragment[0] &= 0x7f;
    fragment.extend_from_slice(&[0x88, 0]);
    client.write_all(&fragment).await.unwrap();
    assert!(
        timeout(Duration::from_secs(1), stream.try_get_websocket_request())
            .await
            .unwrap()
            .is_err()
    );
    client
        .write_all(&WebSocketFrame::create_frame_list(b"accepted").concat())
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), stream.try_get_websocket_request())
            .await
            .unwrap()
            .unwrap(),
        b"accepted"
    );
}

#[tokio::test]
async fn websocket_retains_partial_frame_when_read_is_cancelled() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let frame: Vec<u8> = WebSocketFrame::create_frame_list(b"partial-message").concat();
    client.write_all(&frame[..3]).await.unwrap();
    let mut reading: Pin<Box<dyn Future<Output = Result<Vec<u8>, RequestError>> + '_>> =
        Box::pin(stream.try_get_websocket_request());
    let pending: bool =
        poll_fn(|cx: &mut Context<'_>| Poll::Ready(reading.as_mut().poll(cx).is_pending())).await;
    assert!(pending);
    drop(reading);
    client.write_all(&frame[3..]).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), stream.try_get_websocket_request())
            .await
            .unwrap()
            .unwrap(),
        b"partial-message"
    );
}

#[tokio::test]
async fn websocket_preserves_multiple_frames_read_together() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let first: Vec<u8> = WebSocketFrame::create_frame_list(b"first").concat();
    let second: Vec<u8> = WebSocketFrame::create_frame_list(b"second").concat();
    client.write_all(&[first, second].concat()).await.unwrap();
    for expected in [b"first".as_slice(), b"second".as_slice()] {
        assert_eq!(
            timeout(Duration::from_secs(1), stream.try_get_websocket_request())
                .await
                .unwrap()
                .unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn websocket_idle_read_returns_storage_to_pool() {
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let (_client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut reading: Pin<Box<dyn Future<Output = Result<Vec<u8>, RequestError>> + '_>> =
        Box::pin(stream.try_get_websocket_request());
    assert!(
        poll_fn(|cx: &mut Context<'_>| { Poll::Ready(reading.as_mut().poll(cx).is_pending()) })
            .await
    );
    assert_eq!(
        READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        1
    );
    drop(reading);
    READ_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
}

#[tokio::test]
async fn websocket_reads_frame_buffered_after_http_upgrade() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(4096);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let mut bytes: Vec<u8> = b"GET /ws HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
    bytes.extend(WebSocketFrame::create_frame_list(b"upgrade-data").concat());
    client.write_all(&bytes).await.unwrap();
    assert_eq!(
        stream.try_get_http_request().await.unwrap().get_path(),
        "/ws"
    );
    assert_eq!(
        timeout(Duration::from_secs(1), stream.try_get_websocket_request())
            .await
            .unwrap()
            .unwrap(),
        b"upgrade-data"
    );
}

#[tokio::test]
async fn websocket_rejects_half_closed_partial_frame_without_hanging() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let frame: Vec<u8> = WebSocketFrame::create_frame_list(b"truncated").concat();
    client.write_all(&frame[..3]).await.unwrap();
    client.shutdown().await.unwrap();
    assert!(
        timeout(Duration::from_secs(1), stream.try_get_websocket_request())
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn websocket_keeps_parser_state_unallocated_when_idle_and_replies_to_ping() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream = Stream::from_transport(
        TestTransport::new(server),
        RequestConfig::low_security(),
        false,
    );
    let mut idle_read: Pin<Box<dyn Future<Output = Result<Vec<u8>, RequestError>> + '_>> =
        Box::pin(stream.try_get_websocket_request());
    assert!(
        poll_fn(|cx: &mut Context<'_>| Poll::Ready(idle_read.as_mut().poll(cx).is_pending())).await
    );
    drop(idle_read);
    assert!(!stream.has_websocket_state());
    let mut wire: Vec<u8> = vec![0x89, 0x04, b'p', b'i', b'n', b'g'];
    wire.extend(WebSocketFrame::create_frame_list(b"hello").concat());
    client.write_all(&wire).await.unwrap();
    let msg: Vec<u8> = timeout(Duration::from_secs(1), stream.try_get_websocket_request())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(msg, b"hello");
    assert!(!stream.has_websocket_state());
    let mut pong: [u8; 6] = [0u8; 6];
    let n: usize = timeout(Duration::from_secs(1), client.read_exact(&mut pong))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 6);
    assert_eq!(pong, [0x8A, 0x04, b'p', b'i', b'n', b'g']);
}

#[tokio::test]
async fn websocket_short_read_timeout_emits_ping_then_times_out() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut cfg: RequestConfig = RequestConfig::default();
    cfg.set_read_timeout_ms(60);
    let mut stream: Stream = Stream::from_transport(TestTransport::new(server), cfg, false);
    let read_res: Result<Vec<u8>, RequestError> =
        timeout(Duration::from_secs(1), stream.try_get_websocket_request())
            .await
            .unwrap();
    assert!(matches!(read_res, Err(RequestError::ReadTimeout(_))));
    let mut ping: [u8; 2] = [0u8; 2];
    let n: usize = timeout(Duration::from_secs(1), client.read_exact(&mut ping))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 2);
    assert_eq!(ping, PING_FRAME);
}

#[tokio::test]
async fn test_transport_default_methods_and_stream_formatting() {
    let (_client, server): (DuplexStream, DuplexStream) = duplex(64);
    let mut transport: TestTransport = TestTransport::new(server);
    assert!(transport.as_any_mut().is_none());
    assert!(!transport.supports_direct_response());
    let mut response: Response = Response::default();
    let direct_res: Option<Poll<io::Result<()>>> = poll_fn(|cx: &mut Context<'_>| {
        Poll::Ready(Pin::new(&mut transport).poll_write_response(cx, &mut response, false))
    })
    .await;
    assert!(direct_res.is_none());
    let stream: Stream = Stream::from_transport(transport, RequestConfig::default(), false);
    let display_text: String = format!("{stream}");
    let debug_text: String = format!("{stream:?}");
    let pretty_text: String = format!("{stream:#?}");
    assert!(!display_text.is_empty());
    assert!(!debug_text.is_empty());
    assert!(!pretty_text.is_empty());
    struct FailWriter(usize);
    impl fmt::Write for FailWriter {
        fn write_str(&mut self, _s: &str) -> fmt::Result {
            if self.0 == 0 {
                return Err(fmt::Error);
            }
            self.0 -= 1;
            Ok(())
        }
    }
    let mut limit: usize = 0;
    loop {
        let mut writer: FailWriter = FailWriter(limit);
        if fmt::write(&mut writer, format_args!("{stream:?}")).is_ok() {
            break;
        }
        limit += 1;
    }
}

#[tokio::test]
async fn test_stream_conversions_cached_addrs_send_and_direct_response() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound: SocketAddr = listener.local_addr().unwrap();
    let _client: TcpStream = TcpStream::connect(bound).await.unwrap();
    let (server, _peer): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut tcp_stream: Stream = Stream::new(server, RequestConfig::default(), false);
    let p1: SocketAddr = tcp_stream.get_peer_addr().unwrap();
    let p2: SocketAddr = tcp_stream.get_peer_addr().unwrap();
    assert_eq!(p1, p2);
    let l1: SocketAddr = tcp_stream.get_local_addr().unwrap();
    let l2: SocketAddr = tcp_stream.get_local_addr().unwrap();
    assert_eq!(l1, l2);
    tcp_stream.clear_cached_addrs();
    assert_eq!(tcp_stream.get_peer_addr().unwrap(), p1);
    assert_eq!(tcp_stream.get_local_addr().unwrap(), l1);
    let ref_addr: usize = usize::from(&tcp_stream);
    let mut_addr: usize = usize::from(&mut tcp_stream);
    assert_eq!(ref_addr, mut_addr);
    let via_ref: &Stream = tcp_stream.as_ref();
    assert_eq!(via_ref as *const Stream as usize, ref_addr);
    let via_mut: &mut Stream = tcp_stream.as_mut();
    assert_eq!(via_mut as *const Stream as usize, ref_addr);
    let leaked: &'static Stream = unsafe { tcp_stream.leak() };
    assert_eq!(leaked as *const Stream as usize, ref_addr);
    let leaked_mut: &'static mut Stream = unsafe { tcp_stream.leak_mut() };
    assert_eq!(leaked_mut as *const Stream as usize, ref_addr);
    let (mut client_dup, server_dup): (DuplexStream, DuplexStream) = duplex(65536);
    client_dup
        .write_all(b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut stream: Stream = Stream::from_transport(
        TestTransport::new(server_dup),
        RequestConfig::default(),
        false,
    );
    assert_eq!(stream.get_request_target_slice(), None);
    let _: Request = stream.try_get_http_request().await.unwrap();
    assert_eq!(stream.get_request_target_slice(), Some("/one"));
    stream.send(b"part1").await;
    let big_chunk: Vec<u8> = vec![b'x'; PIPELINED_WRITE_FLUSH_THRESHOLD + 8];
    stream.send(&big_chunk).await;
    stream.send_list([b"a".as_slice(), b"b".as_slice()]).await;
    stream.flush().await;
    let mut resp: Response = Response::default();
    resp.set_body(b"small");
    assert!(stream.try_send_response(&mut resp).await.is_ok());
    assert!(stream.try_send_response_head(&mut resp).await.is_ok());
    let mut big_resp: Response = Response::default();
    big_resp.set_body(vec![b'z'; PIPELINED_WRITE_FLUSH_THRESHOLD + 8]);
    assert!(stream.try_send_response(&mut big_resp).await.is_ok());
    let mut big_head_resp: Response = Response::default();
    big_head_resp.set_header("x-big", "y".repeat(PIPELINED_WRITE_FLUSH_THRESHOLD + 8));
    assert!(
        stream
            .try_send_response_head(&mut big_head_resp)
            .await
            .is_ok()
    );
    let _: Request = stream.try_get_http_request().await.unwrap();
    assert!(stream.try_send_response(&mut resp).await.is_ok());
    assert!(stream.try_send_response_head(&mut resp).await.is_ok());
    stream.shutdown().await.unwrap();
    let (_c_closed, s_closed): (DuplexStream, DuplexStream) = duplex(64);
    let mut closed_stream: Stream =
        Stream::from_transport(TestTransport::new(s_closed), RequestConfig::default(), true);
    assert!(closed_stream.try_send_response(&mut resp).await.is_err());
    assert!(
        closed_stream
            .try_send_response_head(&mut resp)
            .await
            .is_err()
    );
    let (_c_dir, s_dir): (DuplexStream, DuplexStream) = duplex(256);
    let mut dir_stream: Stream = Stream::from_transport(
        DirectResponseTransport::new(s_dir, false, true),
        RequestConfig::default(),
        false,
    );
    assert!(dir_stream.try_send_response(&mut resp).await.is_ok());
    let (_c_dir_h, s_dir_h): (DuplexStream, DuplexStream) = duplex(256);
    let mut dir_head_stream: Stream = Stream::from_transport(
        DirectResponseTransport::new(s_dir_h, false, true),
        RequestConfig::default(),
        false,
    );
    assert!(
        dir_head_stream
            .try_send_response_head(&mut resp)
            .await
            .is_ok()
    );
    let (_c_fb, s_fb): (DuplexStream, DuplexStream) = duplex(4096);
    let mut fb_stream: Stream = Stream::from_transport(
        DirectResponseTransport::new(s_fb, true, false),
        RequestConfig::default(),
        false,
    );
    assert!(fb_stream.try_send_response(&mut resp).await.is_ok());
    assert!(fb_stream.try_send_response_head(&mut resp).await.is_ok());
    let mut fail_transport: Box<dyn Transport> = Box::new(FailingTransport);
    let mut fail_reader: PooledReader<'_> = PooledReader::new(&mut fail_transport, Vec::new(), 64);
    assert!(fail_reader.fill_buf().await.is_err());
    let mut fail_stream: Stream =
        Stream::from_transport(FailingTransport, RequestConfig::default(), false);
    assert!(fail_stream.try_get_http_request().await.is_err());
}

#[tokio::test]
async fn test_stream_http_paths_incomplete_head_leftover_continue_and_fallback() {
    let (mut client_eof, server_eof): (DuplexStream, DuplexStream) = duplex(64);
    client_eof.shutdown().await.unwrap();
    let mut eof_stream: Stream = Stream::from_transport(
        TestTransport::new(server_eof),
        RequestConfig::default(),
        false,
    );
    assert!(matches!(
        eof_stream.try_get_http_request().await,
        Err(RequestError::ClientClosedConnection(_))
    ));
    let mut low_stream: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([Ok(
            b"GET /low HTTP/1.1\r\nHost: ex\r\n\r\n".to_vec(),
        )])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        low_stream.try_get_http_request().await.unwrap().get_path(),
        "/low"
    );
    let mut err2_stream: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"GET /err2 ".to_vec()),
            Err(io::Error::other("second read fail")),
        ])),
        RequestConfig::default(),
        false,
    );
    assert!(err2_stream.try_get_http_request().await.is_err());
    let mut inc_fixed_body: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"POST /inc ".to_vec()),
            Ok(b"HTTP/1.1\r\nHost: ex\r\nContent-Length: 4\r\n\r\nabcdGET /next HTTP/1.1\r\nHost: ex\r\n\r\n".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    let r1: Request = inc_fixed_body.try_get_http_request().await.unwrap();
    assert_eq!(r1.get_body(), b"abcd");
    let r2: Request = inc_fixed_body.try_get_http_request().await.unwrap();
    assert_eq!(r2.get_path(), "/next");
    let mut inc_fixed_exact: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"GET /exact ".to_vec()),
            Ok(b"HTTP/1.1\r\nHost: ex\r\n\r\n".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        inc_fixed_exact
            .try_get_http_request()
            .await
            .unwrap()
            .get_path(),
        "/exact"
    );
    let mut inc_fixed_partial: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"POST /part ".to_vec()),
            Ok(b"HTTP/1.1\r\nHost: ex\r\nContent-Length: 6\r\n\r\nab".to_vec()),
            Ok(b"cdef".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        inc_fixed_partial
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"abcdef"
    );
    let mut inc_chunked: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"POST /ch ".to_vec()),
            Ok(b"HTTP/1.1\r\nHost: ex\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()),
            Ok(b"2\r\nhi\r\n0\r\n\r\n".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        inc_chunked.try_get_http_request().await.unwrap().get_body(),
        b"hi"
    );
    let mut fast_chunked_zero_avail: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"POST /c0 HTTP/1.1\r\nHost: ex\r\nExpect: \"a\\\"b\", a\\b, 100-continue, other\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()),
            Ok(b"2\r\nok\r\n0\r\n\r\n".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        fast_chunked_zero_avail
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"ok"
    );
    let mut continue_fixed: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"POST /cf HTTP/1.1\r\nHost: ex\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n".to_vec()),
            Ok(b"body".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        continue_fixed
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"body"
    );
    let mut pipe_leftover: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"GET /1 HTTP/1.1\r\nHost: ex\r\n\r\nPOST /2 HTTP/1.1\r\nHost: ex\r\nContent-Length: 3\r\n\r\nabcPOST /3 HTTP/1.1\r\nHost: ex\r\nContent-Length: 5\r\n\r\nhe".to_vec()),
            Ok(b"lloPOST /4 HTTP/1.1\r\nHost: ex\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        pipe_leftover
            .try_get_http_request()
            .await
            .unwrap()
            .get_path(),
        "/1"
    );
    assert_eq!(
        pipe_leftover
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"abc"
    );
    assert_eq!(
        pipe_leftover
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"hello"
    );
    assert_eq!(
        pipe_leftover
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"x"
    );
    let mut pipe_chunked_leftover: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([Ok(
            b"GET /p1 HTTP/1.1\r\nHost: ex\r\n\r\nPOST /p2 HTTP/1.1\r\nHost: ex\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n"
                .to_vec(),
        )])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        pipe_chunked_leftover
            .try_get_http_request()
            .await
            .unwrap()
            .get_path(),
        "/p1"
    );
    assert_eq!(
        pipe_chunked_leftover
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"z"
    );
    let mut fallback_stream: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"POST /fb ".to_vec()),
            Ok(b"HTTP/1.1\r\nHost: ex\r\n".to_vec()),
            Ok(b"Content-Length: 4\r\n\r\ndata".to_vec()),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        fallback_stream
            .try_get_http_request()
            .await
            .unwrap()
            .get_body(),
        b"data"
    );
    let mut fallback_low: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"GET /fblow ".to_vec()),
            Ok(b"HTTP/1.1\r\n".to_vec()),
            Ok(b"Host: ex\r\n\r\n".to_vec()),
        ])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        fallback_low
            .try_get_http_request()
            .await
            .unwrap()
            .get_path(),
        "/fblow"
    );
}

#[tokio::test]
async fn test_stream_pool_helpers_and_timer_reset() {
    COMPRESS_BODY_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    let _: Vec<u8> = take_compress_buffer();
    return_compress_buffer(Vec::new());
    return_compress_buffer(Vec::with_capacity(DEFAULT_BUFFER_SIZE * 8 + 1));
    for _ in 0..=B_16 {
        return_compress_buffer(Vec::with_capacity(64));
    }
    let reused_comp: Vec<u8> = take_compress_buffer();
    assert!(reused_comp.capacity() >= 64);
    COMPRESS_BODY_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    for _ in 0..=MAX_POOLED_HEADER_ENTRIES {
        return_header_entry(("k".to_string(), VecDeque::from(["v".to_string()])));
    }
    return_header_entries(vec![(
        "extra".to_string(),
        VecDeque::from(["v".to_string()]),
    )]);
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    let big_key: String = String::with_capacity(MAX_POOLED_HEADER_STRING_CAPACITY + 16);
    let big_deque: VecDeque<String> = VecDeque::with_capacity(MAX_POOLED_HEADER_VALUE_CAPACITY + 4);
    let big_val: String = String::with_capacity(MAX_POOLED_HEADER_STRING_CAPACITY + 16);
    let mut batch: Vec<(String, VecDeque<String>)> = vec![
        (big_key, VecDeque::new()),
        ("ok".to_string(), big_deque),
        ("ok1".to_string(), VecDeque::from([big_val.clone()])),
        (
            "ok2".to_string(),
            VecDeque::from(["small".to_string(), big_val]),
        ),
        (
            "ok3".to_string(),
            VecDeque::from(["a".to_string(), "b".to_string()]),
        ),
    ];
    for idx in 0..=MAX_POOLED_HEADER_ENTRIES {
        batch.push((format!("k{idx}"), VecDeque::from(["v".to_string()])));
    }
    return_header_entries(batch);
    HEADER_ENTRY_POOL
        .with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| pool.borrow_mut().clear());
    let mut timer_slot: Option<Pin<Box<Sleep>>> = None;
    let mut first_polled: bool = false;
    let mut fut1: Pin<&mut _> = pin!(poll_fn(|cx: &mut Context<'_>| {
        if !first_polled {
            first_polled = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(1_usize)
        }
    }));
    assert_eq!(
        poll_with_timeout(fut1.as_mut(), &mut timer_slot, Duration::from_secs(10)).await,
        Some(1)
    );
    let mut fut2: Pin<&mut _> = pin!(poll_fn(|_cx: &mut Context<'_>| -> Poll<()> {
        Poll::Pending
    }));
    assert_eq!(
        poll_with_timeout(fut2.as_mut(), &mut timer_slot, Duration::from_millis(5)).await,
        None
    );
}

#[tokio::test]
async fn test_stream_websocket_close_fragments_errors_drain_and_heartbeat() {
    let (_c_closed, s_closed): (DuplexStream, DuplexStream) = duplex(64);
    let mut closed_ws: Stream =
        Stream::from_transport(TestTransport::new(s_closed), RequestConfig::default(), true);
    assert!(closed_ws.try_get_websocket_request().await.is_err());
    let mut fail_ws: Stream =
        Stream::from_transport(FailingTransport, RequestConfig::default(), false);
    assert!(fail_ws.try_get_websocket_request().await.is_err());
    let mut cfg_short: RequestConfig = RequestConfig::default();
    cfg_short.set_read_timeout_ms(60);
    let mut after_http_ws: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"GET /ws ".to_vec()),
            Ok(b"HTTP/1.1\r\n".to_vec()),
            Ok(b"Host: ex\r\n\r\n\x89\x02hi\x8A\x00\x81\x02ok".to_vec()),
        ])),
        cfg_short,
        false,
    );
    let _: Request = after_http_ws.try_get_http_request().await.unwrap();
    after_http_ws
        .try_send(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        after_http_ws.try_get_websocket_request().await.unwrap(),
        b"ok"
    );
    let mut slice_check: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(b"GET /slice HTTP/1.1\r\nHost: ex\r\n\r\n".to_vec()),
            Ok(vec![0x81, 0x01, b'x']),
        ])),
        RequestConfig::low_security(),
        false,
    );
    let _: Request = slice_check.try_get_http_request().await.unwrap();
    assert_eq!(slice_check.get_request_target_slice(), Some("/slice"));
    assert_eq!(slice_check.try_get_websocket_request().await.unwrap(), b"x");
    assert_eq!(slice_check.get_request_target_slice(), None);
    let ws_err_payloads: [Vec<u8>; 10] = [
        vec![0xC1, 0x00],
        vec![0x88, 0x00],
        vec![0x88, 0x01, 0x00],
        vec![0x88, 0x02, 0x03, 0xED],
        vec![0x88, 0x02, 0x03, 0xE8],
        vec![0x88, 0x02, 0x03, 0xEF],
        vec![0x88, 0x02, 0x0B, 0xB8],
        vec![0x88, 0x03, 0x03, 0xE8, 0xFF],
        vec![0x81, 0x01, 0xFF],
        vec![0x80, 0x01, b'a'],
    ];
    for frame in ws_err_payloads {
        let mut s: Stream = Stream::from_transport(
            ScriptedReadTransport::new(VecDeque::from([Ok(frame)])),
            RequestConfig::low_security(),
            false,
        );
        assert!(s.try_get_websocket_request().await.is_err());
    }
    let mut bin_and_pong: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x8A, 0x00]),
            Ok(vec![0x82, 0x02, 0xFF, 0xFE]),
        ])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        bin_and_pong.try_get_websocket_request().await.unwrap(),
        vec![0xFF, 0xFE]
    );
    let mut buffered_ping_and_bad_cont: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([Ok(vec![
            0x81, 0x01, b'a', 0x89, 0x01, b'p', 0x8A, 0x00, 0x80, 0x01, b'z',
        ])])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        buffered_ping_and_bad_cont
            .try_get_websocket_request()
            .await
            .unwrap(),
        b"a"
    );
    assert!(
        buffered_ping_and_bad_cont
            .try_get_websocket_request()
            .await
            .is_err()
    );
    let mut frag_text: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x01, 0x02, b'h', b'e']),
            Ok(vec![0x00, 0x01, b'l']),
            Ok(vec![0x80, 0x02, b'l', b'o']),
        ])),
        RequestConfig::default(),
        false,
    );
    assert_eq!(
        frag_text.try_get_websocket_request().await.unwrap(),
        b"hello"
    );
    let mut frag_low_bin: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x02, 0x01, 0xFF]),
            Ok(vec![0x80, 0x01, 0xFE]),
        ])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        frag_low_bin.try_get_websocket_request().await.unwrap(),
        vec![0xFF, 0xFE]
    );
    let mut frag_bad_utf8: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x01, 0x01, 0xC3]),
            Ok(vec![0x80, 0x01, 0x28]),
        ])),
        RequestConfig::default(),
        false,
    );
    assert!(frag_bad_utf8.try_get_websocket_request().await.is_err());
    let mut frag_double_data: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x01, 0x01, b'a']),
            Ok(vec![0x81, 0x01, b'b']),
        ])),
        RequestConfig::default(),
        false,
    );
    assert!(frag_double_data.try_get_websocket_request().await.is_err());
    let mut small_cfg: RequestConfig = RequestConfig::default();
    small_cfg.set_max_body_size(4);
    let mut frag_too_large: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x01, 0x03, b'a', b'b', b'c']),
            Ok(vec![0x80, 0x03, b'd', b'e', b'f']),
        ])),
        small_cfg,
        false,
    );
    assert!(frag_too_large.try_get_websocket_request().await.is_err());
    let mut unread_cap_stream: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![
                0x82, 126, 0x00, 0xFF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ]),
            Ok(vec![0x00]),
        ])),
        small_cfg,
        false,
    );
    let mut cap_low: RequestConfig = RequestConfig::default();
    cap_low.set_max_body_size(4);
    let mut big_partial: Vec<u8> = vec![0x82, 0x04, 1, 2, 3, 4];
    big_partial.extend_from_slice(&[0x82, 126, 0x01, 0x00]);
    big_partial.extend_from_slice(&[0xAA_u8; 20]);
    let mut over_cap_stream: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([Ok(big_partial), Ok(vec![0x00])])),
        cap_low,
        false,
    );
    assert_eq!(
        over_cap_stream.try_get_websocket_request().await.unwrap(),
        vec![1, 2, 3, 4]
    );
    assert!(over_cap_stream.try_get_websocket_request().await.is_err());
    assert!(unread_cap_stream.try_get_websocket_request().await.is_err());
    let mut partial_mid_cursor: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x81, 0x01, b'a', 0x81, 0x01, b'b', 0x81, 0x03, b'x']),
            Ok(vec![b'y', b'z']),
        ])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        partial_mid_cursor
            .try_get_websocket_request()
            .await
            .unwrap(),
        b"a"
    );
    assert_eq!(
        partial_mid_cursor
            .try_get_websocket_request()
            .await
            .unwrap(),
        b"b"
    );
    assert_eq!(
        partial_mid_cursor
            .try_get_websocket_request()
            .await
            .unwrap(),
        b"xyz"
    );
    let large_len: usize = MAX_POOLED_READ_BUFFER_SIZE + 16;
    let mut drain_wire: Vec<u8> = vec![0x82, 127];
    drain_wire.extend_from_slice(&(large_len as u64).to_be_bytes());
    drain_wire.resize(drain_wire.len() + large_len, 0x42_u8);
    drain_wire.extend_from_slice(&[0x81, 0x02, b'o', b'k']);
    let mut drain_stream: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([
            Ok(vec![0x81, 0x01, b'1']),
            Ok(drain_wire[..100].to_vec()),
            Ok(drain_wire[100..].to_vec()),
        ])),
        RequestConfig::low_security(),
        false,
    );
    assert_eq!(
        drain_stream.try_get_websocket_request().await.unwrap(),
        b"1"
    );
    assert_eq!(
        drain_stream
            .try_get_websocket_request()
            .await
            .unwrap()
            .len(),
        large_len
    );
    assert_eq!(
        drain_stream.try_get_websocket_request().await.unwrap(),
        b"ok"
    );
    let mut short_ready_ws: Stream = Stream::from_transport(
        ScriptedReadTransport::new(VecDeque::from([Ok(vec![0x81, 0x01, b'w'])])),
        cfg_short,
        false,
    );
    assert_eq!(
        short_ready_ws.try_get_websocket_request().await.unwrap(),
        b"w"
    );
    let mut wheel_cfg: RequestConfig = RequestConfig::default();
    wheel_cfg.set_read_timeout_ms(2000);
    let (mut c_w1, s_w1): (DuplexStream, DuplexStream) = duplex(256);
    let mut w1: Stream = Stream::from_transport(TestTransport::new(s_w1), wheel_cfg, false);
    c_w1.write_all(&[0x81, 0x01, b'1']).await.unwrap();
    assert_eq!(w1.try_get_websocket_request().await.unwrap(), b"1");
    c_w1.write_all(&[0x81, 0x01, b'2']).await.unwrap();
    assert_eq!(w1.try_get_websocket_request().await.unwrap(), b"2");
    let (mut c_w2, s_w2): (DuplexStream, DuplexStream) = duplex(256);
    let mut w2: Stream = Stream::from_transport(TestTransport::new(s_w2), wheel_cfg, false);
    let w2_ping_task: JoinHandle<Result<Vec<u8>, RequestError>> =
        spawn(async move { w2.try_get_websocket_request().await });
    let mut ping_w2: [u8; 2] = [0u8; 2];
    timeout(Duration::from_secs(3), c_w2.read_exact(&mut ping_w2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ping_w2, PING_FRAME);
    c_w2.write_all(&[0x81, 0x01, b'3']).await.unwrap();
    assert_eq!(w2_ping_task.await.unwrap().unwrap(), b"3");
    let w1_reuse_task: JoinHandle<Result<Vec<u8>, RequestError>> =
        spawn(async move { w1.try_get_websocket_request().await });
    let mut ping_w1: [u8; 2] = [0u8; 2];
    timeout(Duration::from_secs(3), c_w1.read_exact(&mut ping_w1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ping_w1, PING_FRAME);
    c_w1.write_all(&[0x81, 0x01, b'a']).await.unwrap();
    assert_eq!(w1_reuse_task.await.unwrap().unwrap(), b"a");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ws_heartbeat_wheel_revive_and_cleanup() {
    let mut toctou_cfg: RequestConfig = RequestConfig::default();
    toctou_cfg.set_read_timeout_ms(2002);
    let (mut c_toctou, s_toctou): (DuplexStream, DuplexStream) = duplex(128);
    let mut toctou_stream: Stream =
        Stream::from_transport(TestTransport::new(s_toctou), toctou_cfg, false);
    c_toctou.write_all(&[0x81, 0x01, b't']).await.unwrap();
    assert_eq!(
        toctou_stream.try_get_websocket_request().await.unwrap(),
        b"t"
    );
    let registry: &'static WsHeartbeatRegistry = WS_HEARTBEAT_WHEELS.get().unwrap();
    let key: (Id, u64) = (Handle::current().id(), 1001);
    let rx_revived: Receiver<u64> = {
        let guard: sync::MutexGuard<'_, HashMap<(Id, u64), Arc<WsHeartbeatWheel>>> =
            registry.lock().unwrap();
        drop(toctou_stream);
        thread::sleep(Duration::from_millis(90));
        guard.get(&key).unwrap().subscribe_staggered()
    };
    sleep(Duration::from_millis(90)).await;
    drop(rx_revived);
    for _ in 0..40 {
        let still_present: bool = registry.lock().unwrap().contains_key(&key);
        if !still_present {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    assert!(!registry.lock().unwrap().contains_key(&key));
}

#[tokio::test]
async fn test_stream_parsed_keep_alive_write_buffer_flushes_and_direct_buffered() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(1024);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    assert_eq!(stream.get_parsed_keep_alive(), None);
    client
        .write_all(
            b"GET /x HTTP/1.1\r\nHost: localhost\r\n\r\nGET /y HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    let mut req: Request = Request::default();
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.get_path(), "/x");
    assert_eq!(stream.get_parsed_keep_alive(), Some(true));
    stream.try_send(b"buf0").await.unwrap();
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.get_path(), "/y");
    let writer_z: JoinHandle<()> = spawn(async move {
        let mut drain: [u8; 4] = [0u8; 4];
        client.read_exact(&mut drain).await.unwrap();
        assert_eq!(&drain, b"buf0");
        client
            .write_all(b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\nGET /b HTTP/1.1\r\nHo")
            .await
            .unwrap();
        let mut buf: [u8; 4] = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"buf1");
        client
            .write_all(b"st: localhost\r\nContent-Length: 4\r\n\r\nab")
            .await
            .unwrap();
        sleep(Duration::from_millis(10)).await;
        client.write_all(b"cd").await.unwrap();
    });
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.get_path(), "/a");
    stream.try_send(b"buf1").await.unwrap();
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.get_path(), "/b");
    assert_eq!(req.get_body(), b"abcd");
    writer_z.await.unwrap();
    let (mut c_fb, s_fb): (DuplexStream, DuplexStream) = duplex(1024);
    let mut fb_stream: Stream =
        Stream::from_transport(TestTransport::new(s_fb), RequestConfig::default(), false);
    c_fb.write_all(b"GET /1 HTTP/1.1\r\nHost: localhost\r\n\r\nPOST /2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhi")
        .await
        .unwrap();
    fb_stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.get_path(), "/1");
    fb_stream.try_send(b"buf2").await.unwrap();
    let fb_writer: JoinHandle<()> = spawn(async move {
        let mut buf: [u8; 4] = [0u8; 4];
        c_fb.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"buf2");
        c_fb.write_all(b"123").await.unwrap();
    });
    fb_stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.get_path(), "/2");
    assert_eq!(req.get_body(), b"hi123");
    fb_writer.await.unwrap();
    let (mut c_dir, s_dir): (DuplexStream, DuplexStream) = duplex(1024);
    let mut dir_stream: Stream = Stream::from_transport(
        DirectResponseTransport::new(s_dir, false, false),
        RequestConfig::default(),
        false,
    );
    c_dir
        .write_all(
            b"GET /d1 HTTP/1.1\r\nHost: localhost\r\n\r\nGET /d2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    dir_stream.try_fill_http_request(&mut req).await.unwrap();
    dir_stream.try_send(b"pre").await.unwrap();
    let mut resp: Response = Response::default();
    resp.set_body(b"ok");
    dir_stream.try_send_response(&mut resp).await.unwrap();
    dir_stream.try_send_response_head(&mut resp).await.unwrap();
    dir_stream.try_flush_write_buffer().await.unwrap();
    let mut out: [u8; 16] = [0u8; 16];
    let n: usize = c_dir.read(&mut out).await.unwrap();
    assert!(n > 0);
    let addr_ref: usize = usize::from(&dir_stream);
    let round_ref: &Stream = <&Stream>::from(addr_ref);
    assert_eq!(usize::from(round_ref), addr_ref);
    let addr_mut: usize = usize::from(&mut dir_stream);
    let round_mut: &mut Stream = <&mut Stream>::from(addr_mut);
    assert_eq!(usize::from(&*round_mut), addr_mut);
}

#[tokio::test]
async fn test_stream_vectored_send_and_write_buffer_shrink() {
    let mut big_resp: Response = Response::default();
    big_resp.set_body(vec![b'z'; 4096]);
    let mut vec_stream: Stream = Stream::from_transport(
        VectoredMockTransport::new(32, true, false, false),
        RequestConfig::default(),
        false,
    );
    vec_stream.try_send_response(&mut big_resp).await.unwrap();
    let mut zero_stream: Stream = Stream::from_transport(
        VectoredMockTransport::new(64, false, true, false),
        RequestConfig::default(),
        false,
    );
    assert!(zero_stream.try_send_response(&mut big_resp).await.is_err());
    let mut err_stream: Stream = Stream::from_transport(
        VectoredMockTransport::new(64, false, false, true),
        RequestConfig::default(),
        false,
    );
    assert!(err_stream.try_send_response(&mut big_resp).await.is_err());
    let mut gzip_big: Response = Response::default();
    gzip_big
        .set_header(CONTENT_ENCODING, GZIP)
        .set_body(vec![b'q'; 4096]);
    let mut fallback_vec: Stream = Stream::from_transport(
        VectoredMockTransport::new(usize::MAX, false, false, false),
        RequestConfig::default(),
        false,
    );
    fallback_vec.try_send_response(&mut gzip_big).await.unwrap();
    let (mut client_big, server_big): (DuplexStream, DuplexStream) = duplex(128 * 1024);
    let mut shrink_stream: Stream = Stream::from_transport(
        TestTransport::new(server_big),
        RequestConfig::default(),
        false,
    );
    let mut huge_resp: Response = Response::default();
    huge_resp.set_body(vec![b'a'; 80_000]);
    let reader: JoinHandle<usize> = spawn(async move {
        let mut total: usize = 0;
        let mut buf: [u8; 4096] = [0; 4096];
        loop {
            let n: usize = client_big.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    });
    shrink_stream
        .try_send_response(&mut huge_resp)
        .await
        .unwrap();
    drop(shrink_stream);
    assert!(reader.await.unwrap() > 80_000);
}

#[tokio::test]
async fn write_buffer_pool_edges_and_reuse_across_response_and_head() {
    WRITE_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
    return_write_buffer(Vec::new());
    return_write_buffer(Vec::with_capacity(MAX_RETAINED_WRITE_BUFFER_CAPACITY + 1));
    assert_eq!(
        WRITE_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        0
    );
    for _ in 0..MAX_POOLED_READ_BUFFERS + 2 {
        return_write_buffer(Vec::with_capacity(256));
    }
    assert_eq!(
        WRITE_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow().len()),
        MAX_POOLED_READ_BUFFERS
    );
    let (mut client_a, server_a): (DuplexStream, DuplexStream) = duplex(8192);
    let mut stream_a: Stream = Stream::from_transport(
        TestTransport::new(server_a),
        RequestConfig::default(),
        false,
    );
    let mut resp: Response = Response::default();
    resp.set_body(b"hi");
    stream_a.try_send_response(&mut resp).await.unwrap();
    stream_a.try_send_response(&mut resp).await.unwrap();
    drop(stream_a);
    let mut out_a: Vec<u8> = Vec::new();
    let _: usize = client_a.read_to_end(&mut out_a).await.unwrap();
    assert!(!out_a.is_empty());
    let (mut client_b, server_b): (DuplexStream, DuplexStream) = duplex(8192);
    let mut stream_b: Stream = Stream::from_transport(
        TestTransport::new(server_b),
        RequestConfig::default(),
        false,
    );
    stream_b.try_send_response_head(&mut resp).await.unwrap();
    stream_b.try_send_response_head(&mut resp).await.unwrap();
    drop(stream_b);
    let mut out_b: Vec<u8> = Vec::new();
    let _: usize = client_b.read_to_end(&mut out_b).await.unwrap();
    assert!(!out_b.is_empty());
    let (mut client_p, server_p): (DuplexStream, DuplexStream) = duplex(8192);
    let mut stream_p: Stream = Stream::from_transport(
        TestTransport::new(server_p),
        RequestConfig::default(),
        false,
    );
    client_p
        .write_all(
            b"GET /1 HTTP/1.1\r\nHost: localhost\r\n\r\nGET /2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    let _: Request = stream_p.try_get_http_request().await.unwrap();
    stream_p.try_send_response(&mut resp).await.unwrap();
    let _: Request = stream_p.try_get_http_request().await.unwrap();
    stream_p.try_send_response(&mut resp).await.unwrap();
    drop(stream_p);
    let mut out_p: Vec<u8> = Vec::new();
    let _: usize = client_p.read_to_end(&mut out_p).await.unwrap();
    assert!(!out_p.is_empty());
    WRITE_BUFFER_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().clear());
}

#[tokio::test]
async fn request_fast_header_user_agent_and_upgrade_paths() {
    let (mut client, server): (DuplexStream, DuplexStream) = duplex(8192);
    let mut stream: Stream =
        Stream::from_transport(TestTransport::new(server), RequestConfig::default(), false);
    let raw: &[u8] = b"GET /ua?k=v&flag HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench/1.0\r\nUpgrade: custom\r\nAccept: */*\r\nAccept-Encoding: identity\r\nAccept-Language: en\r\nAuthorization: Bearer tok\r\nContent-Type: text/plain\r\nCookie: sid=1\r\nConnection: keep-alive\r\n\r\nGET /ua?k=v&flag HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nGET /v10?a=1?b=2#h1#h2 HTTP/1.0\r\nHost: localhost\r\n\r\nGET /v10#h?q=1 HTTP/1.0\r\nHost: localhost\r\n\r\n";
    client.write_all(raw).await.unwrap();
    let mut req: Request = Request::default();
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(
        req.try_get_header_front(USER_AGENT).as_deref(),
        Some("bench/1.0")
    );
    assert_eq!(req.try_get_header_front(UPGRADE).as_deref(), Some("custom"));
    assert_eq!(
        req.try_get_header_front(AUTHORIZATION).as_deref(),
        Some("Bearer tok")
    );
    assert_eq!(
        req.try_get_header_front(CONTENT_TYPE).as_deref(),
        Some("text/plain")
    );
    assert_eq!(req.try_get_header_front(COOKIE).as_deref(), Some("sid=1"));
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(req.try_get_query_front("k").as_deref(), Some("v"));
    assert!(req.get_querys().contains_key("flag"));
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(*req.get_version(), HttpVersion::Http1_0);
    assert_eq!(req.get_path(), "/v10");
    stream.try_fill_http_request(&mut req).await.unwrap();
    assert_eq!(*req.get_version(), HttpVersion::Http1_0);
    assert_eq!(req.get_path(), "/v10");
    let mut resp_not_found: Response = Response::default();
    resp_not_found
        .set_status_code(HttpStatus::NotFound.code())
        .set_body(b"no");
    stream.try_send_response(&mut resp_not_found).await.unwrap();
    let mut resp_reason: Response = Response::default();
    resp_reason
        .set_status_code(HttpStatus::Ok.code())
        .set_reason_phrase("Custom")
        .set_body(b"ok");
    stream.try_send_response(&mut resp_reason).await.unwrap();
    let mut resp_10: Response = Response::default();
    resp_10
        .set_version(HttpVersion::Http1_0)
        .set_status_code(HttpStatus::Ok.code())
        .set_body(b"ok");
    stream.try_send_response(&mut resp_10).await.unwrap();
    for bad_req in [
        &b"GET /bad\x01 HTTP/1.0\r\nHost: localhost\r\n\r\n"[..],
        &b"GET /bad\x7f HTTP/1.0\r\nHost: localhost\r\n\r\n"[..],
        &b"GET  HTTP/1.0\r\nHost: localhost\r\n\r\n"[..],
        &b"GET /ok HTTP/9.9\r\nHost: localhost\r\n\r\n"[..],
    ] {
        let (mut c_bad, s_bad): (DuplexStream, DuplexStream) = duplex(1024);
        let mut st_bad: Stream =
            Stream::from_transport(TestTransport::new(s_bad), RequestConfig::default(), false);
        c_bad.write_all(bad_req).await.unwrap();
        assert!(st_bad.try_get_http_request().await.is_err());
    }
}
