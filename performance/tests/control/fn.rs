use super::*;

fn build_test_quic_client_endpoint(ca_path: &str) -> Endpoint {
    let mut roots: RootCertStore = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca_path).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let versions: &[&'static SupportedProtocolVersion] = &[&TLS13];
    let mut tls: ClientConfig =
        ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_HTTP3.to_vec()];
    let quic: QuicClientConfig = QuicClientConfig::try_from(tls).unwrap();
    let mut ep: Endpoint = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    ep
}

#[test]
fn protocol_impl_covers_all_variants() {
    assert_eq!(Protocol::from_name("http1"), Some(Protocol::Http1));
    assert_eq!(Protocol::from_name("http1-tls"), Some(Protocol::Http1Tls));
    assert_eq!(Protocol::from_name("http2"), Some(Protocol::H2c));
    assert_eq!(Protocol::from_name("http2-tls"), Some(Protocol::H2Tls));
    assert_eq!(Protocol::from_name("http3"), Some(Protocol::Http3));
    assert_eq!(Protocol::from_name("other"), None);
    assert!(!Protocol::Http1.uses_tls());
    assert!(Protocol::Http1Tls.uses_tls());
    assert!(!Protocol::H2c.uses_tls());
    assert!(Protocol::H2Tls.uses_tls());
    assert!(Protocol::Http3.uses_tls());
    assert_eq!(Protocol::Http1.alpn(), ALPN_HTTP1);
    assert_eq!(Protocol::Http1Tls.alpn(), ALPN_HTTP1);
    assert_eq!(Protocol::H2c.alpn(), ALPN_HTTP2);
    assert_eq!(Protocol::H2Tls.alpn(), ALPN_HTTP2);
    assert_eq!(Protocol::Http3.alpn(), ALPN_HTTP3);
}

#[test]
fn parsers_answers_and_server_config_cover_all_branches() {
    assert_eq!(
        query_value("flag&q=hyperlane", "q"),
        Some("hyperlane".to_owned())
    );
    assert_eq!(query_value("a=1&b=2", "q"), None);
    assert_eq!(
        answer_for("/api/user/42", "", None, b"").body,
        b"user 42".to_vec()
    );
    assert_eq!(
        answer_for("/api/search", "q=abc", None, b"").body,
        b"q=abc".to_vec()
    );
    assert_eq!(
        answer_for("/api/headers", "", Some("alpha"), b"").body,
        b"tag=alpha".to_vec()
    );
    assert_eq!(
        answer_for("/api/headers", "", None, b"").body,
        b"tag=".to_vec()
    );
    assert_eq!(
        answer_for("/api/echo", "", None, b"hello").body,
        b"hello".to_vec()
    );
    assert_eq!(
        answer_for("/", "", None, b"").body,
        BODY_ROOT.as_bytes().to_vec()
    );
    assert!(keep_certificate(Ok(CertificateDer::from(vec![1u8]))).is_some());
    assert!(keep_certificate(Err(pem::Error::NoItemsFound)).is_none());
    assert_eq!(find_line_end(b"GET / HTTP/1.1\r\n"), Some(16));
    assert_eq!(find_line_end(b"no-newline"), None);
    assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
    assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n"), None);
    assert_eq!(find_head_end(b"ab"), None);
    assert_eq!(
        parse_request_line(b"GET /api/search?q=1 HTTP/1.1\r\n"),
        ("/api/search".to_owned(), "q=1".to_owned())
    );
    assert_eq!(
        parse_request_line(b"GET / HTTP/1.1\r\n"),
        ("/".to_owned(), String::new())
    );
    assert_eq!(
        parse_request_line(b"incomplete"),
        (String::new(), String::new())
    );
    assert_eq!(
        announced_length(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\n"),
        11
    );
    assert_eq!(announced_length(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), 0);
    assert_eq!(
        parse_header(
            b"GET / HTTP/1.1\r\nHost: x\r\nx-bench-tag: alpha\r\n\r\n",
            "x-bench-tag"
        ),
        Some("alpha".to_owned())
    );
    assert_eq!(
        parse_header(
            b"GET / HTTP/1.1\r\n\r\nx-bench-tag: late\r\n",
            "x-bench-tag"
        ),
        None
    );
    assert_eq!(
        parse_header(b"GET / HTTP/1.1\r\nHost: x", "x-bench-tag"),
        None
    );
    let response: Vec<u8> = build_http1_response(b"ok");
    assert!(response.ends_with(b"content-length: 2\r\n\r\nok"));
    let certs: TempCertDir = TempCertDir::new("cfg");
    assert!(build_server_config("/nonexistent/cert.pem", &certs.key(), ALPN_HTTP1).is_err());
    assert!(build_server_config(&certs.cert(), "/nonexistent/key.pem", ALPN_HTTP1).is_err());
    let empty_cert: PathBuf = certs.path.join("empty.pem");
    fs::write(&empty_cert, b"").unwrap();
    assert!(
        build_server_config(&empty_cert.display().to_string(), &certs.key(), ALPN_HTTP1).is_err()
    );
    assert!(build_server_config(&certs.cert(), &certs.key(), ALPN_HTTP1).is_ok());
    assert!(
        build_server_config_with_versions(&certs.cert(), &certs.key(), ALPN_HTTP1, &[]).is_err()
    );
    let _: String = format!("{RingCryptoProvider:?}");
    assert!(map_random_result(Err(Unspecified)).is_err());
}

#[tokio::test]
async fn serve_http1_covers_split_reads_and_io_errors() {
    let split: MockTransport = MockTransport::new(
        vec![
            Ok(b"POST /api/echo HTTP/1.1\r\nContent-Length: 5\r\n\r\n".to_vec()),
            Ok(b"hello".to_vec()),
        ],
        false,
    );
    assert!(serve_http1(Box::new(split)).await.is_ok());
    let read_err: MockTransport =
        MockTransport::new(vec![Err(io::Error::other("read boom"))], false);
    assert!(serve_http1(Box::new(read_err)).await.is_err());
    let write_err: MockTransport =
        MockTransport::new(vec![Ok(b"GET / HTTP/1.1\r\n\r\n".to_vec())], true);
    assert!(serve_http1(Box::new(write_err)).await.is_ok());
}

#[tokio::test]
async fn serve_http2_covers_handshake_requests_and_resets() {
    let bad_h2: MockTransport = MockTransport::new(vec![Ok(b"not-h2\r\n".to_vec())], false);
    assert!(serve_http2(Box::new(bad_h2)).await.is_err());
    let (client_io, server_io): (DuplexStream, DuplexStream) = duplex(16 * 1024);
    let server_task: JoinHandle<Result<(), String>> = spawn(serve_http2(Box::new(server_io)));
    let (mut sender, conn) = h2::client::handshake(client_io).await.unwrap();
    let driver: JoinHandle<()> = spawn(async move {
        let _: bool = conn.await.is_ok();
    });
    let get_req: Request<()> = Request::builder()
        .method(Method::GET)
        .uri("http://bench/api/headers?q=1")
        .header(HEADER_TAG, "alpha")
        .body(())
        .unwrap();
    let (resp_fut, _) = sender.send_request(get_req, true).unwrap();
    let resp: Response<RecvStream> = resp_fut.await.unwrap();
    let body_bytes: Vec<u8> = read_h2_body(resp.into_body()).await.unwrap();
    assert_eq!(body_bytes, b"tag=alpha");
    let post_req: Request<()> = Request::builder()
        .method(Method::POST)
        .uri("http://bench/api/echo")
        .body(())
        .unwrap();
    let (post_fut, mut send_body) = sender.send_request(post_req, false).unwrap();
    send_body
        .send_data(Bytes::from_static(b"hello"), true)
        .unwrap();
    let post_resp: Response<RecvStream> = post_fut.await.unwrap();
    let post_bytes: Vec<u8> = read_h2_body(post_resp.into_body()).await.unwrap();
    assert_eq!(post_bytes, b"hello");
    let reset_req: Request<()> = Request::builder()
        .method(Method::POST)
        .uri("http://bench/api/echo")
        .body(())
        .unwrap();
    let (reset_fut, mut reset_body) = sender.send_request(reset_req, false).unwrap();
    reset_body.send_reset(Reason::CANCEL);
    drop(reset_fut);
    let server_result: Result<(), String> = server_task.await.unwrap();
    driver.abort();
    assert!(server_result.is_err());
    let (mut client_raw, server_raw): (DuplexStream, DuplexStream) = duplex(16 * 1024);
    let bad_frame_task: JoinHandle<Result<(), String>> = spawn(serve_http2(Box::new(server_raw)));
    client_raw
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    client_raw
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    client_raw
        .write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let _: Result<(), io::Error> = client_raw.shutdown().await;
    assert!(bad_frame_task.await.unwrap().is_ok());
    let (mut client_rst_io, server_rst_io): (DuplexStream, DuplexStream) = duplex(16 * 1024);
    let rst_server: JoinHandle<Result<(), String>> = spawn(serve_http2(Box::new(server_rst_io)));
    let mut payload: Vec<u8> = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    payload.extend_from_slice(&[
        0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 6, 1, 5, 0, 0, 0, 1, 0x82, 0x84, 0x86, 0x41, 0x01, b'a',
        0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8,
    ]);
    client_rst_io.write_all(&payload).await.unwrap();
    drop(client_rst_io);
    let _: Result<(), String> = rst_server.await.unwrap();
}

#[tokio::test]
async fn serve_http3_and_setup_errors_cover_all_branches() {
    let certs: TempCertDir = TempCertDir::new("h3");
    assert!(
        serve_stream("999.999.999.999:0", Protocol::Http1, None, None)
            .await
            .is_err()
    );
    assert!(
        serve_stream("127.0.0.1:0", Protocol::Http1Tls, None, None)
            .await
            .is_err()
    );
    assert!(
        serve_stream(
            "127.0.0.1:0",
            Protocol::Http1Tls,
            Some("/nonexistent/cert.pem".to_owned()),
            Some("/nonexistent/key.pem".to_owned()),
        )
        .await
        .is_err()
    );
    assert!(serve_http3("127.0.0.1:0", None, None).await.is_err());
    assert!(
        serve_http3("not-an-addr", Some(certs.cert()), Some(certs.key()))
            .await
            .is_err()
    );
    assert!(
        serve_http3("192.0.2.1:8080", Some(certs.cert()), Some(certs.key()))
            .await
            .is_err()
    );
    let server_ep: Endpoint =
        build_quic_endpoint("127.0.0.1:0", &certs.cert(), &certs.key()).unwrap();
    let addr: SocketAddr = server_ep.local_addr().unwrap();
    let client_ep: Endpoint = build_test_quic_client_endpoint(&certs.ca());
    let accept_ok: JoinHandle<Result<(), String>> = spawn({
        let ep: Endpoint = server_ep.clone();
        async move {
            let conn: Connection = ep.accept().await.unwrap().await.unwrap();
            serve_http3_connection(conn).await
        }
    });
    let client_conn: Connection = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut h3_conn, mut send_req) = h3::client::builder()
        .build(h3_quinn::Connection::new(client_conn.clone()))
        .await
        .unwrap();
    let h3_driver: JoinHandle<()> = spawn(async move {
        drop(poll_fn(|cx: &mut Context<'_>| h3_conn.poll_close(cx)).await);
    });
    let req: Request<()> = Request::builder()
        .method(Method::POST)
        .uri("https://bench/api/echo?q=1")
        .header(HEADER_TAG, "alpha")
        .body(())
        .unwrap();
    let mut stream: client::RequestStream<BidiStream<Bytes>, Bytes> =
        send_req.send_request(req).await.unwrap();
    stream
        .send_data(Bytes::from_static(b"hello"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    drop(stream.recv_response().await.unwrap());
    let mut got: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.recv_data().await.unwrap() {
        got.extend_from_slice(chunk.chunk());
    }
    assert_eq!(got, b"hello");
    drop(send_req);
    h3_driver.abort();
    client_conn.close(0u8.into(), b"done");
    assert!(accept_ok.await.unwrap().is_ok());
    let accept_closed: JoinHandle<Result<(), String>> = spawn({
        let ep: Endpoint = server_ep.clone();
        async move {
            let conn: Connection = ep.accept().await.unwrap().await.unwrap();
            conn.close(1u8.into(), b"closed");
            serve_http3_connection(conn).await
        }
    });
    let _c2: Connection = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
    assert!(accept_closed.await.unwrap().is_err());
    let accept_bad_stream: JoinHandle<Result<(), String>> = spawn({
        let ep: Endpoint = server_ep.clone();
        async move {
            let conn: Connection = ep.accept().await.unwrap().await.unwrap();
            serve_http3_connection(conn).await
        }
    });
    let c3: Connection = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut send_uni, _) = c3.open_bi().await.unwrap();
    send_uni.write_all(&[0xff, 0xff, 0xff, 0xff]).await.unwrap();
    send_uni.finish().unwrap();
    assert!(accept_bad_stream.await.unwrap().is_ok());
    let accept_body_err: JoinHandle<Result<(), String>> = spawn({
        let ep: Endpoint = server_ep.clone();
        async move {
            let conn: Connection = ep.accept().await.unwrap().await.unwrap();
            serve_http3_connection(conn).await
        }
    });
    let c4: Connection = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut h3_conn4, mut send_req4) = h3::client::builder()
        .build(h3_quinn::Connection::new(c4.clone()))
        .await
        .unwrap();
    let h3_driver4: JoinHandle<()> = spawn(async move {
        drop(poll_fn(|cx: &mut Context<'_>| h3_conn4.poll_close(cx)).await);
    });
    let req4: Request<()> = Request::builder()
        .method(Method::POST)
        .uri("https://bench/api/echo")
        .body(())
        .unwrap();
    let mut stream4: client::RequestStream<BidiStream<Bytes>, Bytes> =
        send_req4.send_request(req4).await.unwrap();
    stream4
        .send_data(Bytes::from_static(b"part"))
        .await
        .unwrap();
    sleep(Duration::from_millis(40)).await;
    stream4.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    c4.close(1u8.into(), b"abort");
    let body_res: Result<(), String> = accept_body_err.await.unwrap();
    h3_driver4.abort();
    assert!(body_res.is_err());
    client_ep.close(0u8.into(), b"done");
    server_ep.close(0u8.into(), b"done");
}
