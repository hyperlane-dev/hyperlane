use super::*;

#[test]
fn chunked_decoder_handles_multiple_chunks() {
    let mut decoder: ChunkedDecoder = ChunkedDecoder::new();
    assert!(
        decoder
            .advance(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
            .unwrap()
    );
    assert_eq!(decoder.into_decoded().unwrap(), b"hello world");
}

#[test]
fn split_multi_byte_preserves_non_overlapping_segments() {
    assert_eq!(
        split_multi_byte(b"left::middle::right", b"::"),
        vec![
            b"left".as_slice(),
            b"middle".as_slice(),
            b"right".as_slice()
        ]
    );
    assert_eq!(
        split_multi_byte(b"::left::::", b"::"),
        vec![b"".as_slice(), b"left".as_slice(), b"".as_slice()]
    );
}

#[test]
fn split_multi_byte_skips_overlapping_matches() {
    assert_eq!(
        split_multi_byte(b"aaaaa", b"aa"),
        vec![b"".as_slice(), b"".as_slice(), b"a".as_slice()]
    );
}

#[test]
fn split_multi_byte_handles_empty_delimiters_and_inputs() {
    assert_eq!(
        split_multi_byte(b"payload", b""),
        vec![b"payload".as_slice()]
    );
    assert!(split_multi_byte(b"", b"::").is_empty());
    assert_eq!(split_multi_byte(b"one", b"longer"), vec![b"one".as_slice()]);
}

#[test]
fn split_http_head_preserves_body_leading_crlf() {
    assert_eq!(
        split_multi_byte(b"HTTP/1.1 200 OK\r\n\r\n\r\n", b"\r\n\r\n"),
        vec![b"HTTP/1.1 200 OK".as_slice(), b"\r\n".as_slice()]
    );
}

#[test]
fn whitespace_split_ignores_empty_space_and_tab_runs() {
    assert_eq!(
        split_whitespace(b" \tGET\t /path  HTTP/1.1 \t"),
        vec![
            b"GET".as_slice(),
            b"/path".as_slice(),
            b"HTTP/1.1".as_slice()
        ]
    );
    assert!(split_whitespace(b" \t ").is_empty());
    assert!(split_whitespace(b"").is_empty());
}

#[test]
fn wire_request_builder_keeps_binary_body_and_delimiters() {
    let request: Vec<u8> = build_http_request(
        "POST",
        "/upload".to_owned(),
        b"Content-Length: 3\r\n".to_vec(),
        Some(vec![0, 255, 13]),
        "HTTP/1.1".to_owned(),
    );
    assert_eq!(
        request,
        b"POST /upload HTTP/1.1\r\nContent-Length: 3\r\n\r\n\0\xff\r"
    );
    let empty: Vec<u8> = build_http_request(
        "GET",
        "/".to_owned(),
        Vec::new(),
        None,
        "HTTP/1.1".to_owned(),
    );
    assert_eq!(empty, b"GET / HTTP/1.1\r\n\r\n");
}

#[test]
fn line_delimiter_search_respects_offsets_and_partial_input() {
    let data: &[u8] = b"one\r\n\r\ntwo\r\n";
    assert_eq!(find_crlf(data, 0), Some(3));
    assert_eq!(find_crlf(data, 5), Some(5));
    assert_eq!(find_double_crlf(data, 0), Some(3));
    assert_eq!(find_double_crlf(data, 4), None);
    assert_eq!(find_crlf(data, data.len()), None);
    assert_eq!(find_double_crlf(b"\r\n\r", 0), None);
}

#[test]
fn case_insensitive_search_handles_binary_and_empty_patterns() {
    assert_eq!(
        find_pattern_case_insensitive(b"\xffContent-TYPE: bin", b"content-type:"),
        Some(1)
    );
    assert_eq!(find_pattern_case_insensitive(b"abAB", b"AB"), Some(0));
    assert_eq!(find_pattern_case_insensitive(b"short", b"longer"), None);
    assert_eq!(find_pattern_case_insensitive(b"body", b""), None);
}

#[test]
fn chunked_body_parser_decodes_extensions_and_binary_payloads() {
    assert_eq!(
        parse_chunked_body(b"3;name=value\r\na\0\xff\r\n2\r\nbc\r\n0\r\n\r\n").unwrap(),
        b"a\0\xffbc"
    );
    assert!(parse_chunked_body(b"2\r\nok\r\n4\r\nno").is_err());
    assert!(parse_chunked_body(b"invalid\r\nbytes").is_err());
}

#[test]
fn response_header_helpers_accept_case_insensitive_wire_names() {
    let headers: &[u8] =
        b"HTTP/1.1 200 OK\r\nCoNtEnT-LeNgTh: 12\r\nTransfer-Encoding: Chunked\r\n\r\n";
    assert_eq!(get_content_length(headers).unwrap(), Some(12));
    assert!(is_chunked_encoding(headers).unwrap());
    assert_eq!(
        get_content_length(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(),
        None
    );
    assert!(!is_chunked_encoding(b"Content-Length: 0\r\n").unwrap());
}

#[test]
fn decimal_and_status_parsers_cover_valid_and_invalid_ascii() {
    assert!(parse_decimal_bytes(b" \t123rest").is_err());
    assert_eq!(parse_decimal_bytes(b"0007").unwrap(), 7);
    assert!(parse_decimal_bytes(b"x123").is_err());
    assert!(parse_decimal_bytes(b"").is_err());
    assert_eq!(parse_status_code(b"204"), 204);
    for invalid in [
        b"".as_slice(),
        b"20".as_slice(),
        b"2000".as_slice(),
        b"2x0".as_slice(),
    ] {
        assert_eq!(parse_status_code(invalid), 0);
    }
}

#[test]
fn response_buffer_growth_covers_each_capacity_branch() {
    assert_eq!(calculate_buffer_capacity(b"data", 4, 8), 0);
    assert_eq!(calculate_buffer_capacity(b"data", 1, 0), 1024);
    assert_eq!(calculate_buffer_capacity(b"data", 8, 8), 16);
    assert_eq!(calculate_buffer_capacity(b"data", 20, 8), 36);
}

#[test]
fn response_header_parser_extracts_redirect_length_and_chunked_state() {
    let fixed: Option<(ResponseFraming, Option<Vec<u8>>)> = parse_response_headers(
        b"HTTP/1.1 302 Found\r\nLocation:/next\r\nContent-Length: 4\r\n\r\n",
        false,
    )
    .unwrap();
    assert_eq!(
        fixed,
        Some((ResponseFraming::Fixed(4), Some(b"/next".to_vec())))
    );
    let chunked: Option<(ResponseFraming, Option<Vec<u8>>)> = parse_response_headers(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        false,
    )
    .unwrap();
    assert_eq!(chunked, Some((ResponseFraming::Chunked, None)));
}

#[test]
fn response_header_lookup_ignores_prefixed_names_and_body_fields() {
    for response in [
        b"HTTP/1.1 200 OK\r\nX-Content-Length: 999\r\nX-Transfer-Encoding: chunked\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 200 OK\r\nX-Note: Content-Length: 999; Transfer-Encoding: chunked\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 200 OK\r\n\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n".as_slice(),
    ] {
        assert_eq!(get_content_length(response).unwrap(), None);
        assert!(!is_chunked_encoding(response).unwrap());
    }
    assert_eq!(
        get_content_length(
            b"HTTP/1.1 200 OK\r\nX-Content-Length: 999\r\nContent-Length: 5\r\n\r\n"
        )
        .unwrap(),
        Some(5)
    );
}

#[test]
fn response_content_length_rejects_non_decimal_values() {
    for value in ["5x", "+5", "-5", "0x5", "", "5 5", "5\t5", "5, 5", "\x005"] {
        let headers: String = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\n");
        assert!(get_content_length(headers.as_bytes()).is_err(), "{value:?}");
    }
    assert_eq!(
        get_content_length(b"Content-Length:\t 0005 \t\r\n\r\n").unwrap(),
        Some(5)
    );
}

#[test]
fn response_content_length_rejects_overflow_without_panicking() {
    let overflow: String = format!("{}0", usize::MAX);
    let headers: String = format!("HTTP/1.1 200 OK\r\nContent-Length: {overflow}\r\n\r\n");
    assert!(matches!(
        parse_decimal_bytes(overflow.as_bytes()),
        Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))
    ));
    let overflow_alpha: String = format!("{overflow}x");
    assert!(matches!(
        parse_decimal_bytes(overflow_alpha.as_bytes()),
        Err(RequestError::InvalidContentLength(HttpStatus::BadRequest))
    ));
    assert!(matches!(
        get_content_length(headers.as_bytes()),
        Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))
    ));
    let maximum: String = format!("Content-Length: {}\r\n\r\n", usize::MAX);
    assert!(matches!(
        get_content_length(maximum.as_bytes()),
        Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))
    ));
}

#[test]
fn response_framing_rejects_transfer_encoding_with_content_length() {
    for headers in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: CHUNKED\r\ncontent-length: 5\r\n\r\n".as_slice(),
    ] {
        assert!(parse_response_headers(headers, false).is_err());
    }
}

#[test]
fn response_framing_rejects_unsupported_transfer_codings() {
    for value in [
        "gzip",
        "chunked, gzip",
        "gzip, chunked",
        "xchunked",
        "chunkedx",
        "chunked;foo=bar",
        "",
        "identity",
    ] {
        let headers: String = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {value}\r\n\r\n");
        assert!(
            is_chunked_encoding(headers.as_bytes()).is_err(),
            "{value:?}"
        );
    }
    assert!(is_chunked_encoding(b"Transfer-Encoding:\t ChUnKeD \t\r\n\r\n").unwrap());
}

#[test]
fn response_framing_rejects_duplicate_length_and_transfer_fields() {
    for headers in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\ncontent-length: 2\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n"
            .as_slice(),
    ] {
        assert!(parse_response_headers(headers, false).is_err());
    }
}

#[test]
fn response_headers_reject_invalid_names_and_control_values() {
    for field in [
        "Content-Length : 5",
        " Content-Length: 5",
        "\tContent-Length: 5",
        "X-Test: a\x00b",
        "X-Test: a\x7fb",
        "X-Test: a\rb",
        "X-Test: a\nb",
    ] {
        let headers: String = format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n");
        assert!(get_content_length(headers.as_bytes()).is_err(), "{field:?}");
    }
}

#[test]
fn chunked_body_rejects_invalid_or_excessive_chunk_sizes() {
    for size in [
        "+1",
        "-1",
        "0x1",
        " 1",
        " 1 ;foo=bar",
        "1 0 ;foo=bar",
        "1\x0b;foo=bar",
        "1 ",
        "1\t",
        "g",
        "",
        "ffffffffffffffffffffffffffffffff",
        "ffffffffffffffff",
        "4000001",
    ] {
        let body: String = format!("{size}\r\nx\r\n0\r\n\r\n");
        assert!(chunked_body_end(body.as_bytes()).is_err(), "{size:?}");
        assert!(parse_chunked_body(body.as_bytes()).is_err(), "{size:?}");
    }
    assert_eq!(parse_chunk_size(b"aBc;name=value").unwrap(), 0xabc);
}

#[test]
fn chunked_body_requires_data_and_final_trailer_delimiters() {
    for body in [
        b"1\r\nxXX0\r\n\r\n".as_slice(),
        b"1\r\nx\r\n0\r\n".as_slice(),
        b"1\r\nx\r\n0\r\nX-Trailer: value\r\n".as_slice(),
    ] {
        assert!(parse_chunked_body(body).is_err());
    }
    assert_eq!(chunked_body_end(b"0\r\n").unwrap(), None);
    assert_eq!(chunked_body_end(b"0\r\n\r\n").unwrap(), Some(5));
    let body: &[u8] = b"1\r\nx\r\n0\r\nX-Trailer: value\r\n\r\n";
    assert_eq!(chunked_body_end(body).unwrap(), Some(body.len()));
    assert_eq!(parse_chunked_body(body).unwrap(), b"x");
}

#[test]
fn response_redirect_uses_exact_location_header() {
    let head: Option<(ResponseFraming, Option<Vec<u8>>)> = parse_response_headers(b"HTTP/1.1 302 Found\r\nX-Location: http://evil.test/\r\nLocation: http://safe.test/\r\nContent-Length: 0\r\n\r\n", false).unwrap();
    assert_eq!(
        head,
        Some((
            ResponseFraming::Fixed(0),
            Some(b"http://safe.test/".to_vec())
        ))
    );
}

#[test]
fn test_chunked_decoder_and_parser_edge_branches() {
    let dec_empty: ChunkedDecoder = ChunkedDecoder::new();
    assert!(dec_empty.has_trailing(0));
    assert!(dec_empty.into_decoded().is_err());
    let mut dec_done: ChunkedDecoder = ChunkedDecoder::new();
    assert!(dec_done.advance(b"0\r\n\r\n").unwrap());
    assert!(dec_done.advance(b"0\r\n\r\n").unwrap());
    assert!(!dec_done.has_trailing(5));
    assert!(dec_done.has_trailing(6));
    assert_eq!(dec_done.into_decoded().unwrap(), b"");
    let mut dec_partial: ChunkedDecoder = ChunkedDecoder::new();
    assert!(!dec_partial.advance(b"5\r\nab").unwrap());
    let mut dec_oversize_trailer: ChunkedDecoder = ChunkedDecoder::new();
    let mut huge_trailer: Vec<u8> = b"0\r\n".to_vec();
    huge_trailer.resize(MAX_RESPONSE_HEAD_BYTES + 10, b'x');
    assert!(dec_oversize_trailer.advance(&huge_trailer).is_err());
    let mut dec_oversize_body: ChunkedDecoder = ChunkedDecoder::new();
    assert!(dec_oversize_body.advance(b"1\r\na\r\n4000000\r\n").is_err());
    assert_eq!(
        split_whitespace(b"left right"),
        vec![b"left".as_slice(), b"right".as_slice()]
    );
    assert_eq!(chunked_body_end_with_len(b"").unwrap(), None);
    assert_eq!(chunked_body_end_with_len(b"1a").unwrap(), None);
    assert_eq!(chunked_body_end_with_len(b"1\r\nx\r\n").unwrap(), None);
    assert!(chunked_body_end_with_len(&huge_trailer).is_err());
    assert!(chunked_body_end_with_len(b"1\r\nx\r\n4000000\r\n").is_err());
    assert_eq!(find_double_crlf(b"a\nb\r\n\rX\r\n\r\n", 0), Some(7));
    assert_eq!(find_crlf(b"abc\n", 0), None);
    assert!(validate_header_block(b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n", b"", true).is_err());
    assert!(
        validate_header_block(
            b"HTTP/1.1 200 OK\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n",
            b"x-dup",
            true
        )
        .is_err()
    );
    assert_eq!(
        validate_header_block(b"X-Key: val", b"x-key", false).unwrap(),
        Some(b"val".as_slice())
    );
    for bad in [
        b"NOPE/1.1 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1X200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 999 Bad\r\n\r\n".as_slice(),
        b"HTTP/1.1 200XOK\r\n\r\n".as_slice(),
        b"http/1.1 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nX-Val: \x00\r\n\r\n".as_slice(),
        b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n".as_slice(),
    ] {
        assert!(parse_response_headers(bad, false).is_err(), "{bad:?}");
    }
    let overflow_cl_head: String =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", usize::MAX);
    assert!(parse_response_headers(overflow_cl_head.as_bytes(), false).is_err());
    assert!(
        parse_final_response_head(overflow_cl_head.as_bytes(), overflow_cl_head.len(), false)
            .is_err()
    );
    assert_eq!(
        parse_response_headers(b"HTTP/1.1 200 OK\r\nX-A: 1", false).unwrap(),
        Some((ResponseFraming::Close, None))
    );
    assert_eq!(
        parse_response_headers(b"HTTP/1.1 200 OK\r\n", false).unwrap(),
        Some((ResponseFraming::Close, None))
    );
    assert_eq!(
        parse_response_headers(
            b"HTTP/1.1 200 OK\r\nLocation: /ignored\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            true
        )
        .unwrap(),
        Some((ResponseFraming::Fixed(0), None))
    );
    for bodyless in [
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n".as_slice(),
        b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
        b"HTTP/1.1 205 Reset Content\r\n\r\n".as_slice(),
        b"HTTP/1.1 304 Not Modified\r\n\r\n".as_slice(),
    ] {
        assert_eq!(
            parse_response_headers(bodyless, false).unwrap(),
            Some((ResponseFraming::Fixed(0), None))
        );
    }
    assert_eq!(
        parse_response_headers(b"HTTP/1.1 100 Continue\r\n\r\n", false).unwrap(),
        None
    );
    for bad_final in [
        b"NOPE/1.1 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1X200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 999 Bad\r\n\r\n".as_slice(),
        b"HTTP/1.1 200XOK\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\n: val\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n".as_slice(),
    ] {
        assert!(
            parse_final_response_head(bad_final, bad_final.len(), false).is_err(),
            "{bad_final:?}"
        );
    }
    let no_crlf_head: ParsedFinalHead = parse_final_response_head(b"HTTP/1.2 200 OK", 15, false)
        .unwrap()
        .unwrap();
    assert!(no_crlf_head.version.is_unknown());
    assert!(no_crlf_head.headers.is_empty());
    let no_trail_crlf: ParsedFinalHead =
        parse_final_response_head(b"HTTP/1.0 200 \r\nConnection: keep-alive, upgrade\r\nX-Empty:\r\nX-Utf8: caf\xc3\xa9\r\nX-Raw: \xff\r\nContent-Length: 0", 110, false)
            .unwrap()
            .unwrap();
    assert_eq!(no_trail_crlf.version, HttpVersion::Http1_0);
    assert_eq!(no_trail_crlf.reason_phrase, "Unknown");
    assert!(no_trail_crlf.allows_keep_alive);
    assert_eq!(
        no_trail_crlf.headers.get("x-utf8").map(String::as_str),
        Some("café")
    );
    assert!(!no_trail_crlf.headers.contains_key("x-raw"));
    let h10_close: ParsedFinalHead = parse_final_response_head(
        b"HTTP/1.0 200 Bad  Gateway\r\nContent-Length: 0\r\n\r\n",
        48,
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(h10_close.reason_phrase, "Bad Gateway");
    assert!(!h10_close.allows_keep_alive);
    let tab_reason_head: ParsedFinalHead =
        parse_final_response_head(b"HTTP/1.1 205 Bad\tGateway\r\n\r\n", 28, false)
            .unwrap()
            .unwrap();
    assert_eq!(tab_reason_head.reason_phrase, "Bad Gateway");
    assert_eq!(tab_reason_head.framing, ResponseFraming::Fixed(0));
    let switching_head: ParsedFinalHead =
        parse_final_response_head(b"HTTP/1.1 101 \xff\r\n\r\n", 18, false)
            .unwrap()
            .unwrap();
    assert_eq!(switching_head.reason_phrase, "\u{fffd}");
    assert_eq!(switching_head.framing, ResponseFraming::Fixed(0));
    assert!(
        parse_final_response_head(
            b"HTTP/1.1 100 Continue\r\nConnection: keep-alive\r\n\r\n",
            49,
            false
        )
        .unwrap()
        .is_none()
    );
    let mut huge_complete: Vec<u8> = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
    huge_complete.resize(MAX_RESPONSE_HEAD_BYTES + 10, b'a');
    huge_complete.extend_from_slice(b"\r\n\r\n");
    let mut interim: usize = 0;
    assert!(find_parsed_final_head(&mut huge_complete, 0, false, &mut interim).is_err());
    let mut huge_incomplete: Vec<u8> = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
    huge_incomplete.resize(MAX_RESPONSE_HEAD_BYTES + 10, b'a');
    assert!(find_parsed_final_head(&mut huge_incomplete, 0, false, &mut interim).is_err());
    let non_matching_len_hdrs: &[u8] =
        b"HTTP/1.1 302 Found\r\nX-Fourteen-Chr: 1\r\nX-Seventeen-Chars: 2\r\nX-Eight8: 3\r\nContent-Length: 0\r\n\r\n";
    let parsed_non_match: ParsedFinalHead =
        parse_final_response_head(non_matching_len_hdrs, non_matching_len_hdrs.len(), false)
            .unwrap()
            .unwrap();
    assert_eq!(parsed_non_match.redirect_url, None);
    assert_eq!(
        parsed_non_match
            .headers
            .get("x-fourteen-chr")
            .map(String::as_str),
        Some("1")
    );
    let long_lo: String = "x-".to_owned() + &"a".repeat(66);
    let long_up: String = "X-".to_owned() + &"B".repeat(66);
    let long_utf8: String = "x-".to_owned() + &"c".repeat(66);
    let long_bad: String = "x-".to_owned() + &"d".repeat(66);
    let long_empty: String = "x-".to_owned() + &"e".repeat(66);
    let mut long_wire: Vec<u8> = Vec::new();
    long_wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nConnection: Upgrade, Close\r\n");
    long_wire.extend_from_slice(format!("{long_lo}: 1\r\n").as_bytes());
    long_wire.extend_from_slice(format!("{long_up}: 2\r\n").as_bytes());
    long_wire.extend_from_slice(format!("{long_utf8}: café\r\n").as_bytes());
    long_wire.extend_from_slice(long_bad.as_bytes());
    long_wire.extend_from_slice(b": \xff\r\n");
    long_wire.extend_from_slice(format!("{long_empty}:\r\nContent-Length: 0\r\n\r\n").as_bytes());
    let parsed_long: ParsedFinalHead =
        parse_final_response_head(&long_wire, long_wire.len(), false)
            .unwrap()
            .unwrap();
    assert!(!parsed_long.allows_keep_alive);
    assert_eq!(
        parsed_long.headers.get(&long_lo).map(String::as_str),
        Some("1")
    );
    assert_eq!(
        parsed_long
            .headers
            .get(&long_up.to_ascii_lowercase())
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(
        parsed_long.headers.get(&long_utf8).map(String::as_str),
        Some("café")
    );
    assert!(!parsed_long.headers.contains_key(&long_bad));
    assert!(!parsed_long.headers.contains_key(&long_empty));
    let long_interim: String = format!("HTTP/1.1 100 Continue\r\n{long_lo}: 1\r\n\r\n");
    assert!(
        parse_final_response_head(long_interim.as_bytes(), long_interim.len(), false)
            .unwrap()
            .is_none()
    );
    assert!(parse_decimal_bytes(b"1234567890123456789x").is_err());
    let fast_hdrs_wire: &[u8] = b"HTTP/1.1 302 Found\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nContent-Encoding: gzip\r\nServer: hyperlane\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nStrict-Transport-Security: max-age=31536000\r\nDate: Fri, 26 Dec 2026 00:00:00 GMT\r\nLocation: /next\r\nLast-Modified: Fri, 26 Dec 2026 00:00:00 GMT\r\nVary: Accept-Encoding\r\nETag: \"v1\"\r\nExpires: 0\r\nX-Request-Id: req-1\r\nX-Content-Type-Options: nosniff\r\nAccess-Control-Allow-Origin: *\r\nC-Other: 1\r\nS-Other: 2\r\nD-Other: 3\r\nT-Other: 4\r\nL-Other: 5\r\nV-Other: 6\r\nE-Other: 7\r\nX-Other: 8\r\nA-Other: 9\r\n\r\n";
    let parsed_fast: ParsedFinalHead =
        parse_final_response_head(fast_hdrs_wire, fast_hdrs_wire.len(), false)
            .unwrap()
            .unwrap();
    assert_eq!(
        parsed_fast.headers.get("etag").map(String::as_str),
        Some("\"v1\"")
    );
    assert_eq!(
        parsed_fast.headers.get("vary").map(String::as_str),
        Some("Accept-Encoding")
    );
    let te_fast_wire: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let parsed_te: ParsedFinalHead =
        parse_final_response_head(te_fast_wire, te_fast_wire.len(), false)
            .unwrap()
            .unwrap();
    assert_eq!(parsed_te.framing, ResponseFraming::Chunked);
    let mut dec_trunc: ChunkedDecoder = ChunkedDecoder::new();
    assert!(!dec_trunc.advance(b"4\r").unwrap());
    let mut dec_bad_lf: ChunkedDecoder = ChunkedDecoder::new();
    assert!(dec_bad_lf.advance(b"4\rx\r\n").is_err());
    let mut dec_oversize: ChunkedDecoder = ChunkedDecoder::new();
    assert!(dec_oversize.advance(b"4000001\r\n").is_err());
    let mut dec_grow: ChunkedDecoder = ChunkedDecoder::new();
    let mut chunk_stream: Vec<u8> = b"1\r\na\r\n".to_vec();
    assert!(!dec_grow.advance(&chunk_stream).unwrap());
    chunk_stream.extend_from_slice(b"80\r\n");
    chunk_stream.extend_from_slice(&[b'b'; 128]);
    chunk_stream.extend_from_slice(b"\r\n0\r\n\r\n");
    assert!(dec_grow.advance(&chunk_stream).unwrap());
    assert_eq!(dec_grow.take_decoded().len(), 129);
    let lower_hdrs_wire: &[u8] = b"HTTP/1.1 302 Found\r\ncontent-type: text/plain\r\ncontent-length: 0\r\nconnection: keep-alive\r\ncache-control: no-store\r\ncontent-encoding: gzip\r\nserver: hyperlane\r\nset-cookie: a=1\r\nset-cookie: b=2\r\nstrict-transport-security: max-age=31536000\r\ndate: Fri, 26 Dec 2026 00:00:00 GMT\r\nlocation: /next\r\nlast-modified: Fri, 26 Dec 2026 00:00:00 GMT\r\nvary: Accept-Encoding\r\netag: \"v1\"\r\nexpires: 0\r\nx-request-id: req-1\r\nx-content-type-options: nosniff\r\naccess-control-allow-origin: *\r\nc-other: 1\r\ns-other: 2\r\nd-other: 3\r\nt-other: 4\r\nl-other: 5\r\nv-other: 6\r\ne-other: 7\r\nx-other: 8\r\na-other: 9\r\n\r\n";
    let parsed_lower: ParsedFinalHead =
        parse_final_response_head(lower_hdrs_wire, lower_hdrs_wire.len(), false)
            .unwrap()
            .unwrap();
    assert_eq!(
        parsed_lower.headers.get("etag").map(String::as_str),
        Some("\"v1\"")
    );
    assert_eq!(
        parsed_lower.headers.get("vary").map(String::as_str),
        Some("Accept-Encoding")
    );
    let lower_te_wire: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
    let parsed_lower_te: ParsedFinalHead =
        parse_final_response_head(lower_te_wire, lower_te_wire.len(), false)
            .unwrap()
            .unwrap();
    assert_eq!(parsed_lower_te.framing, ResponseFraming::Chunked);
    assert!(is_valid_header_name(
        b"x-very-long-valid-header-name-0123456789"
    ));
    assert!(is_valid_header_name(b"x-valid-header-name+extra"));
    assert!(!is_valid_header_name(
        b"x-very-long-bad header-name-0123456789"
    ));
    assert!(!is_valid_header_name(b"abcd bad"));
    assert!(!is_valid_header_name(b"ab "));
}
