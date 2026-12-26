use super::*;

#[tokio::test]
async fn chunked_body_covers_hex_extensions_slow_path_and_errors() {
    let config: RequestConfig = RequestConfig::default();
    let mut body: Vec<u8> = Vec::new();
    let valid_wire: &[u8] = b"a;flag;k=tok;q=\"a\\\"b\"\r\n0123456789\r\n0\r\nX-Note:\tval\r\n\r\n";
    let mut fast_reader: BufReader<Cursor<&[u8]>> = BufReader::new(Cursor::new(valid_wire));
    assert!(
        fill_chunked_body(&mut fast_reader, &mut body, &config)
            .await
            .is_ok()
    );
    assert_eq!(body, b"0123456789");
    let mut slow_reader: BufReader<Cursor<&[u8]>> =
        BufReader::with_capacity(2, Cursor::new(b"5\r\nhello\r\n0\r\n\r\n".as_slice()));
    assert!(
        fill_chunked_body(&mut slow_reader, &mut body, &config)
            .await
            .is_ok()
    );
    assert_eq!(body, b"hello");
    let mut slow_bad_delim: BufReader<Cursor<&[u8]>> =
        BufReader::with_capacity(2, Cursor::new(b"5\r\nhelloXX0\r\n\r\n".as_slice()));
    assert!(
        fill_chunked_body(&mut slow_bad_delim, &mut body, &config)
            .await
            .is_err()
    );
    let mut fast_bad_delim: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new(b"3\r\nabcXX0\r\n\r\n".as_slice()));
    assert!(
        fill_chunked_body(&mut fast_bad_delim, &mut body, &config)
            .await
            .is_err()
    );
    let long_line: Vec<u8> = vec![b'a'; 9000];
    let mut long_reader: BufReader<Cursor<&[u8]>> = BufReader::new(Cursor::new(&long_line));
    assert!(
        fill_chunked_body(&mut long_reader, &mut body, &config)
            .await
            .is_err()
    );
    let invalid_cases: [&[u8]; 18] = [
        b"",
        b"\n",
        b"\r\n",
        b"1\na\r\n0\r\n\r\n",
        b"5\r\nab",
        b"1;=v\r\na\r\n0\r\n\r\n",
        b"1;k=\"\x01\"\r\na\r\n0\r\n\r\n",
        b"1;k=\"\x7f\"\r\na\r\n0\r\n\r\n",
        b"1;k=\"unterminated\r\na\r\n0\r\n\r\n",
        b"0\r\n",
        b"0\r\nX-NoCr: 1\n\r\n",
        b"0\r\n: val\r\n\r\n",
        b"0\r\nbad key: val\r\n\r\n",
        b"0\r\nX-Bad: a\x01b\r\n\r\n",
        b"0\r\nContent-Length: 5\r\n\r\n",
        b"0\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"0\r\nHost: example.com\r\n\r\n",
        b"0\r\nmissing-colon\r\n\r\n",
    ];
    for case in invalid_cases {
        let mut reader: BufReader<Cursor<&[u8]>> = BufReader::new(Cursor::new(case));
        assert!(
            fill_chunked_body(&mut reader, &mut body, &config)
                .await
                .is_err()
        );
    }
    let mut small_key_cfg: RequestConfig = RequestConfig::default();
    small_key_cfg.set_max_header_key_size(3);
    let mut key_reader: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new(b"0\r\nX-Long: 1\r\n\r\n".as_slice()));
    assert!(matches!(
        fill_chunked_body(&mut key_reader, &mut body, &small_key_cfg).await,
        Err(RequestError::HeaderKeyTooLong(_))
    ));
    let mut small_val_cfg: RequestConfig = RequestConfig::default();
    small_val_cfg.set_max_header_value_size(3);
    let mut val_reader: BufReader<Cursor<&[u8]>> =
        BufReader::new(Cursor::new(b"0\r\nX-K: longvalue\r\n\r\n".as_slice()));
    assert!(matches!(
        fill_chunked_body(&mut val_reader, &mut body, &small_val_cfg).await,
        Err(RequestError::HeaderValueTooLong(_))
    ));
}
