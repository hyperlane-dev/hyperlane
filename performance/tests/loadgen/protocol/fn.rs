use super::*;

fn build_test_tls_server_config(cert_path: &str, key_path: &str, alpn: &[u8]) -> ServerConfig {
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for item in CertificateDer::pem_file_iter(cert_path).unwrap() {
        certs.push(item.unwrap());
    }
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_file(key_path).unwrap();
    let versions: &[&'static SupportedProtocolVersion] = &[&TLS13, &TLS12];
    let mut cfg: ServerConfig =
        ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg
}

fn build_test_quic_server(
    cert_path: &str,
    key_path: &str,
    zero_uni: bool,
    zero_bidi: bool,
) -> Endpoint {
    let tls: ServerConfig = build_test_tls_server_config(cert_path, key_path, ALPN_HTTP3);
    let quic: QuicServerConfig = QuicServerConfig::try_from(tls).unwrap();
    let mut transport: TransportConfig = TransportConfig::default();
    if zero_uni {
        transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    }
    if zero_bidi {
        transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    }
    let transport_arc: Arc<TransportConfig> = Arc::new(transport);
    Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic))
            .transport_config(transport_arc)
            .clone(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap()
}

async fn closed_port_addr() -> String {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().to_string()
}

fn sample_protocol_cases() -> Vec<ProtocolCase> {
    vec![
        ProtocolCase {
            bytes: REQUEST_ROOT.as_bytes().to_vec(),
            body: Vec::new(),
            expect_len: 25,
        },
        ProtocolCase {
            bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
            body: BODY_ECHO.as_bytes().to_vec(),
            expect_len: 11,
        },
    ]
}

#[test]
fn protocol_mode_and_build_request_cover_all_branches() {
    assert_eq!(Protocol::from_name("h1"), Some(Protocol::Http1));
    assert_eq!(Protocol::from_name("h1-tls"), Some(Protocol::Http1Tls));
    assert_eq!(Protocol::from_name("h2c"), Some(Protocol::H2c));
    assert_eq!(Protocol::from_name("h2-tls"), Some(Protocol::H2Tls));
    assert_eq!(Protocol::from_name("h3"), Some(Protocol::Http3));
    assert_eq!(Protocol::from_name("other"), None);
    assert_eq!(Protocol::Http1.scheme(), SCHEME_CLEARTEXT);
    assert_eq!(Protocol::H2c.scheme(), SCHEME_CLEARTEXT);
    assert_eq!(Protocol::Http1Tls.scheme(), SCHEME_SECURE);
    assert_eq!(Protocol::H2Tls.scheme(), SCHEME_SECURE);
    assert_eq!(Protocol::Http3.scheme(), SCHEME_SECURE);
    assert_eq!(Mode::from_name("keepalive"), Some(Mode::KeepAlive));
    assert_eq!(Mode::from_name("short"), Some(Mode::Short));
    assert_eq!(Mode::from_name("other"), None);
    let good_case: ProtocolCase = ProtocolCase {
        bytes: b"POST /api/echo HTTP/1.1\r\nHost: bench\r\n\r\n".to_vec(),
        body: b"hello world".to_vec(),
        expect_len: 11,
    };
    let req: Request<()> = build_request(&good_case, "https", "bench");
    assert_eq!(req.method(), Method::POST);
    assert_eq!(req.uri().path(), "/api/echo");
    let bad_case: ProtocolCase = ProtocolCase {
        bytes: b"BAD\x00METHOD /bad\x7furi HTTP/1.1\r\n".to_vec(),
        body: Vec::new(),
        expect_len: 0,
    };
    let fallback_req: Request<()> = build_request(&bad_case, "http", "bad\nauth");
    assert_eq!(fallback_req.method(), Method::GET);
    assert_eq!(fallback_req.uri(), "/");
    assert!(!fallback_req.headers().contains_key(HOST));
}

#[tokio::test]
async fn client_config_resolve_and_transport_cover_all_branches() {
    let certs: TempCertDir = TempCertDir::new("transport");
    assert!(build_client_config("/nonexistent/ca.pem", ALPN_HTTP1).is_err());
    let bad_pem: PathBuf = certs.path.join("bad.pem");
    fs::write(
        &bad_pem,
        "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert!(build_client_config(&bad_pem.display().to_string(), ALPN_HTTP1).is_err());
    let bad_der: PathBuf = certs.path.join("bad_der.pem");
    fs::write(
        &bad_der,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert!(build_client_config(&bad_der.display().to_string(), ALPN_HTTP1).is_err());
    assert!(build_client_config(&certs.ca(), ALPN_HTTP1).is_ok());
    assert!(build_tls_client_config_with_versions(Vec::new(), ALPN_HTTP1, &[]).is_err());
    let _: String = format!("{RingCryptoProvider:?}");
    assert!(map_random_result(Err(Unspecified)).is_err());
    assert!(
        open_quic_connecting(
            "/nonexistent/ca.pem",
            SocketAddr::from(([127, 0, 0, 1], 443))
        )
        .is_err()
    );
    assert!(resolve_address("127.0.0.1:8080").await.is_ok());
    assert!(resolve_address("localhost:8080").await.is_ok());
    assert!(resolve_address("bad-address-without-port").await.is_err());
    let closed: String = closed_port_addr().await;
    assert!(open_plain(&closed).await.is_err());
    assert!(
        open_tls(&closed, "/nonexistent/ca.pem", ALPN_HTTP1)
            .await
            .is_err()
    );
    assert!(open_tls(&closed, &certs.ca(), ALPN_HTTP1).await.is_err());
    assert!(
        open_transport(&closed, Protocol::Http1Tls, None)
            .await
            .is_err()
    );
    assert!(
        open_transport(&closed, Protocol::H2Tls, None)
            .await
            .is_err()
    );
    assert!(
        open_transport(&closed, Protocol::Http3, None)
            .await
            .is_err()
    );
    let non_tls: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let non_tls_addr: String = non_tls.local_addr().unwrap().to_string();
    let drop_task: JoinHandle<()> = spawn(async move {
        if let Ok((stream, _)) = non_tls.accept().await {
            drop(stream);
        }
    });
    assert!(
        open_tls(&non_tls_addr, &certs.ca(), ALPN_HTTP1)
            .await
            .is_err()
    );
    let _: Result<(), JoinError> = drop_task.await;
    let h1_tls_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_tls_addr: String = h1_tls_listener.local_addr().unwrap().to_string();
    let h1_acceptor: TlsAcceptor = TlsAcceptor::from(Arc::new(build_test_tls_server_config(
        &certs.cert(),
        &certs.key(),
        ALPN_HTTP1,
    )));
    let h1_tls_srv: JoinHandle<()> = spawn(async move {
        if let Ok((stream, _)) = h1_tls_listener.accept().await {
            drop(h1_acceptor.accept(stream).await);
        }
    });
    assert!(
        open_transport(&h1_tls_addr, Protocol::Http1Tls, Some(&certs.ca()))
            .await
            .is_ok()
    );
    let _: Result<(), JoinError> = h1_tls_srv.await;
    let h2_tls_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_tls_addr: String = h2_tls_listener.local_addr().unwrap().to_string();
    let h2_acceptor: TlsAcceptor = TlsAcceptor::from(Arc::new(build_test_tls_server_config(
        &certs.cert(),
        &certs.key(),
        ALPN_HTTP2,
    )));
    let h2_tls_srv: JoinHandle<()> = spawn(async move {
        if let Ok((stream, _)) = h2_tls_listener.accept().await {
            drop(h2_acceptor.accept(stream).await);
        }
    });
    assert!(
        open_transport(&h2_tls_addr, Protocol::H2Tls, Some(&certs.ca()))
            .await
            .is_ok()
    );
    let _: Result<(), JoinError> = h2_tls_srv.await;
}

#[tokio::test]
async fn connection_and_http1_loops_cover_all_branches() {
    let mut split_conn: Connection =
        Connection::from_transport(Box::new(MockTransport::new(vec![
            Ok(b"HTTP/1.1 200 OK\r\nContent-".to_vec()),
            Ok(b"Length: 5\r\n\r\n".to_vec()),
            Ok(b"hello".to_vec()),
        ])));
    let mut body: Vec<u8> = Vec::new();
    assert_eq!(split_conn.read_response(&mut body).await.unwrap(), 5);
    assert!(split_conn.read_response(&mut body).await.is_err());
    let mut err_conn: Connection =
        Connection::from_transport(Box::new(MockTransport::new(vec![Err(io::Error::other(
            "socket read boom",
        ))])));
    assert!(err_conn.read_response(&mut body).await.is_err());
    let closed: String = closed_port_addr().await;
    let closed_stats: ConnStats = run_connection(
        closed.clone(),
        build_cases(),
        Arc::new(Barrier::new(1)),
        Instant::now(),
        Instant::now() + Duration::from_millis(50),
        Protocol::Http1,
        None,
    )
    .await;
    assert_eq!(closed_stats.completed, 0);
    let empty_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let empty_addr: String = empty_listener.local_addr().unwrap().to_string();
    let empty_srv: JoinHandle<()> = spawn(async move {
        drop(empty_listener.accept().await);
    });
    let empty_stats: ConnStats = run_connection(
        empty_addr,
        Vec::new(),
        Arc::new(Barrier::new(1)),
        Instant::now(),
        Instant::now() + Duration::from_millis(100),
        Protocol::Http1,
        None,
    )
    .await;
    let _: Result<(), JoinError> = empty_srv.await;
    assert_eq!(empty_stats.completed, 0);
    let bad_len_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_len_addr: String = bad_len_listener.local_addr().unwrap().to_string();
    let bad_len_srv: JoinHandle<()> = spawn(async move {
        if let Ok((mut stream, _)) = bad_len_listener.accept().await {
            let mut buf: [u8; 1024] = [0; 1024];
            drop(stream.read(&mut buf).await);
            drop(
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await,
            );
            drop(stream.read(&mut buf).await);
            drop(stream);
        }
    });
    let two_cases: Vec<Case> = vec![
        Case {
            bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
            body: BODY_ECHO.as_bytes().to_vec(),
            expect_len: 11,
        },
        Case {
            bytes: REQUEST_ROOT.as_bytes().to_vec(),
            body: Vec::new(),
            expect_len: 25,
        },
    ];
    let bad_len_stats: ConnStats = run_connection(
        bad_len_addr,
        two_cases,
        Arc::new(Barrier::new(1)),
        Instant::now(),
        Instant::now() + Duration::from_millis(200),
        Protocol::Http1,
        None,
    )
    .await;
    let _: Result<(), JoinError> = bad_len_srv.await;
    assert!(bad_len_stats.errors >= 2);
    let drop_bytes_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_bytes_addr: String = drop_bytes_listener.local_addr().unwrap().to_string();
    let drop_bytes_srv: JoinHandle<()> = spawn(async move {
        while let Ok((stream, _)) = drop_bytes_listener.accept().await {
            drop(stream);
        }
    });
    let huge_bytes_case: Vec<Case> = vec![Case {
        bytes: vec![b'A'; 4 * 1024 * 1024],
        body: Vec::new(),
        expect_len: 1,
    }];
    let write_bytes_err: ConnStats = run_connection(
        drop_bytes_addr.clone(),
        huge_bytes_case.clone(),
        Arc::new(Barrier::new(1)),
        Instant::now(),
        Instant::now() + Duration::from_millis(200),
        Protocol::Http1,
        None,
    )
    .await;
    assert!(write_bytes_err.errors >= 1);
    let huge_body_case: Vec<Case> = vec![Case {
        bytes: b"POST / HTTP/1.1\r\n\r\n".to_vec(),
        body: vec![b'B'; 4 * 1024 * 1024],
        expect_len: 1,
    }];
    let write_body_err: ConnStats = run_connection(
        drop_bytes_addr.clone(),
        huge_body_case.clone(),
        Arc::new(Barrier::new(1)),
        Instant::now(),
        Instant::now() + Duration::from_millis(200),
        Protocol::Http1,
        None,
    )
    .await;
    assert!(write_body_err.errors >= 1);
    fn make_run(addr: String, warmup_ms: u64, dur_ms: u64, rate: u64) -> Run {
        let warmup_until: Instant = Instant::now() + Duration::from_millis(warmup_ms);
        Run {
            address: addr,
            cases: Vec::new(),
            barrier: Arc::new(Barrier::new(1)),
            warmup_until,
            deadline: warmup_until + Duration::from_millis(dur_ms),
            protocol: Protocol::Http1,
            ca_path: None,
            rate_per_sec: rate,
            connections: 1,
        }
    }
    let short_empty: ConnStats = run_short(make_run(closed.clone(), 0, 100, 100), Vec::new()).await;
    assert_eq!(short_empty.completed, 0);
    let short_closed: ConnStats = run_short(
        make_run(closed, 0, 60, 100),
        vec![Case {
            bytes: REQUEST_ROOT.as_bytes().to_vec(),
            body: Vec::new(),
            expect_len: 25,
        }],
    )
    .await;
    assert!(short_closed.errors >= 1);
    let short_write_bytes: ConnStats = run_short(
        make_run(drop_bytes_addr.clone(), 0, 80, 100),
        huge_bytes_case,
    )
    .await;
    assert!(short_write_bytes.errors >= 1);
    let short_write_body: ConnStats =
        run_short(make_run(drop_bytes_addr, 0, 80, 100), huge_body_case).await;
    assert!(short_write_body.errors >= 1);
    drop_bytes_srv.abort();
    let short_srv_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let short_srv_addr: String = short_srv_listener.local_addr().unwrap().to_string();
    let short_srv: JoinHandle<()> = spawn(async move {
        let mut count: usize = 0;
        while let Ok((mut stream, _)) = short_srv_listener.accept().await {
            count += 1;
            let current: usize = count;
            spawn(async move {
                let mut buf: [u8; 1024] = [0; 1024];
                drop(stream.read(&mut buf).await);
                if current == 2 {
                    drop(
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
                            .await,
                    );
                } else if current == 3 {
                    drop(stream);
                } else {
                    drop(
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world")
                            .await,
                    );
                }
            });
        }
    });
    let short_cases: Vec<Case> = vec![Case {
        bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
        body: BODY_ECHO.as_bytes().to_vec(),
        expect_len: 11,
    }];
    let short_mixed: ConnStats = run_short(
        make_run(short_srv_addr.clone(), 250, 400, 200),
        short_cases.clone(),
    )
    .await;
    assert!(short_mixed.completed >= 1);
    assert!(short_mixed.errors >= 2);
    let short_paced: ConnStats = run_short(make_run(short_srv_addr, 0, 200, 1), short_cases).await;
    assert!(short_paced.completed >= 1);
    short_srv.abort();
}

#[tokio::test]
async fn http2_drivers_cover_all_branches() {
    let closed: String = closed_port_addr().await;
    let base_cases: Vec<ProtocolCase> = vec![
        ProtocolCase {
            bytes: REQUEST_ROOT.as_bytes().to_vec(),
            body: Vec::new(),
            expect_len: 25,
        },
        ProtocolCase {
            bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
            body: BODY_ECHO.as_bytes().to_vec(),
            expect_len: 11,
        },
    ];
    fn make_h2_run(
        addr: String,
        cases: Vec<ProtocolCase>,
        warmup_ms: u64,
        dur_ms: u64,
        rate: u64,
    ) -> Run {
        let warmup_until: Instant = Instant::now() + Duration::from_millis(warmup_ms);
        Run {
            address: addr,
            cases,
            barrier: Arc::new(Barrier::new(1)),
            warmup_until,
            deadline: warmup_until + Duration::from_millis(dur_ms),
            protocol: Protocol::H2c,
            ca_path: None,
            rate_per_sec: rate,
            connections: 1,
        }
    }
    let closed_h2: ConnStats = run_http2(make_h2_run(
        closed.clone(),
        sample_protocol_cases(),
        0,
        50,
        100,
    ))
    .await;
    assert_eq!(closed_h2.completed, 0);
    assert!(
        send_one_http2(&closed, &base_cases[0], Protocol::H2c, None)
            .await
            .is_err()
    );
    let garbage_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let garbage_addr: String = garbage_listener.local_addr().unwrap().to_string();
    let garbage_srv: JoinHandle<()> = spawn(async move {
        while let Ok((mut stream, _)) = garbage_listener.accept().await {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad\r\n\r\n").await;
            drop(stream);
        }
    });
    let bad_hs: ConnStats = run_http2(make_h2_run(
        garbage_addr.clone(),
        sample_protocol_cases(),
        0,
        50,
        100,
    ))
    .await;
    assert_eq!(bad_hs.completed, 0);
    assert!(
        send_one_http2(&garbage_addr, &base_cases[0], Protocol::H2c, None)
            .await
            .is_err()
    );
    garbage_srv.abort();
    let h2_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr: String = h2_listener.local_addr().unwrap().to_string();
    let h2_srv: JoinHandle<()> = spawn(async move {
        let mut mode_idx: usize = 0;
        while let Ok((stream, _)) = h2_listener.accept().await {
            mode_idx += 1;
            let idx: usize = mode_idx;
            spawn(async move {
                let mut builder: Builder = Builder::new();
                if idx == 3 || idx == 4 {
                    builder.max_concurrent_streams(0);
                }
                let Ok(mut conn) = builder.handshake(stream).await else {
                    return;
                };
                if idx == 3 || idx == 4 {
                    conn.graceful_shutdown();
                    drop(conn.accept().await);
                    return;
                }
                let mut req_no: usize = 0;
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    req_no += 1;
                    let mut body_stream: RecvStream = req.into_body();
                    while let Some(Ok(_)) = body_stream.data().await {}
                    if idx == 5 || idx == 6 {
                        respond.send_reset(Reason::CANCEL);
                        continue;
                    }
                    if idx == 7 || idx == 8 {
                        let resp: Response<()> = Response::new(());
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(Bytes::from_static(b"hi"), false);
                            spawn(async move {
                                sleep(Duration::from_millis(40)).await;
                                send.send_reset(Reason::CANCEL);
                            });
                        }
                        continue;
                    }
                    let payload: &[u8] = if idx == 2 && req_no == 1 {
                        b"short"
                    } else if req_no % 2 == 1 {
                        b"hello hyperlane benchmark"
                    } else {
                        b"hello world"
                    };
                    let mut resp: Response<()> = Response::new(());
                    resp.headers_mut()
                        .insert(CONTENT_LENGTH, HeaderValue::from(payload.len()));
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        drop(send.send_data(Bytes::copy_from_slice(payload), true));
                    }
                }
            });
        }
    });
    let h2_empty: ConnStats = run_http2(make_h2_run(h2_addr.clone(), Vec::new(), 0, 50, 100)).await;
    assert_eq!(h2_empty.completed, 0);
    let h2_ok: ConnStats = run_http2(make_h2_run(
        h2_addr.clone(),
        sample_protocol_cases(),
        250,
        400,
        100,
    ))
    .await;
    assert!(h2_ok.completed >= 1);
    assert!(h2_ok.errors >= 1);
    let h2_goaway: ConnStats = run_http2(make_h2_run(
        h2_addr.clone(),
        sample_protocol_cases(),
        0,
        250,
        100,
    ))
    .await;
    assert!(h2_goaway.errors >= 1);
    let _: Result<usize, String> =
        send_one_http2(&h2_addr, &base_cases[0], Protocol::H2c, None).await;
    let h2_resp_rst: ConnStats = run_http2(make_h2_run(
        h2_addr.clone(),
        sample_protocol_cases(),
        0,
        250,
        100,
    ))
    .await;
    assert!(h2_resp_rst.errors >= 1);
    assert!(
        send_one_http2(&h2_addr, &base_cases[0], Protocol::H2c, None)
            .await
            .is_err()
    );
    let h2_body_rst: ConnStats = run_http2(make_h2_run(
        h2_addr.clone(),
        sample_protocol_cases(),
        0,
        250,
        100,
    ))
    .await;
    assert!(h2_body_rst.errors >= 1);
    assert!(
        send_one_http2(&h2_addr, &base_cases[1], Protocol::H2c, None)
            .await
            .is_err()
    );
    let h2_short_empty: ConnStats =
        run_http2_short(make_h2_run(h2_addr.clone(), Vec::new(), 0, 50, 100)).await;
    assert_eq!(h2_short_empty.completed, 0);
    let h2_short_ok: ConnStats = run_http2_short(make_h2_run(
        h2_addr.clone(),
        vec![
            ProtocolCase {
                bytes: REQUEST_ROOT.as_bytes().to_vec(),
                body: Vec::new(),
                expect_len: 25,
            },
            ProtocolCase {
                bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
                body: BODY_ECHO.as_bytes().to_vec(),
                expect_len: 99,
            },
        ],
        250,
        400,
        200,
    ))
    .await;
    assert!(h2_short_ok.completed >= 1);
    assert!(h2_short_ok.errors >= 1);
    let h2_short_paced: ConnStats = run_http2_short(make_h2_run(
        h2_addr.clone(),
        sample_protocol_cases(),
        0,
        200,
        1,
    ))
    .await;
    assert!(h2_short_paced.completed >= 1);
    let h2_short_err: ConnStats =
        run_http2_short(make_h2_run(closed, base_cases, 0, 200, 200)).await;
    assert!(h2_short_err.errors >= 1);
    h2_srv.abort();
}

#[tokio::test]
async fn http3_drivers_and_top_run_cover_all_branches() {
    let certs: TempCertDir = TempCertDir::new("h3drv");
    let cases: Vec<ProtocolCase> = vec![
        ProtocolCase {
            bytes: REQUEST_ROOT.as_bytes().to_vec(),
            body: Vec::new(),
            expect_len: 25,
        },
        ProtocolCase {
            bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
            body: BODY_ECHO.as_bytes().to_vec(),
            expect_len: 11,
        },
    ];
    fn make_h3_run(
        addr: String,
        ca: Option<String>,
        run_cases: Vec<ProtocolCase>,
        warmup_ms: u64,
        dur_ms: u64,
        rate: u64,
    ) -> Run {
        let warmup_until: Instant = Instant::now() + Duration::from_millis(warmup_ms);
        Run {
            address: addr,
            cases: run_cases,
            barrier: Arc::new(Barrier::new(1)),
            warmup_until,
            deadline: warmup_until + Duration::from_millis(dur_ms),
            protocol: Protocol::Http3,
            ca_path: ca,
            rate_per_sec: rate,
            connections: 1,
        }
    }
    assert_eq!(
        run_http3(make_h3_run(
            "127.0.0.1:9".to_owned(),
            None,
            sample_protocol_cases(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    assert_eq!(
        run_http3(make_h3_run(
            "bad-address-without-port".to_owned(),
            Some(certs.ca()),
            sample_protocol_cases(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    assert_eq!(
        run_http3(make_h3_run(
            "127.0.0.1:9".to_owned(),
            Some("/nonexistent/ca.pem".to_owned()),
            sample_protocol_cases(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    assert!(
        send_one_http3("127.0.0.1:9", &cases[0], None)
            .await
            .is_err()
    );
    assert!(
        send_one_http3("bad-address-without-port", &cases[0], Some(certs.ca()))
            .await
            .is_err()
    );
    assert!(
        send_one_http3(
            "127.0.0.1:9",
            &cases[0],
            Some("/nonexistent/ca.pem".to_owned())
        )
        .await
        .is_err()
    );
    let wrong_certs: TempCertDir = TempCertDir::new("h3wrong");
    let wrong_ep: Endpoint =
        build_test_quic_server(&wrong_certs.cert(), &wrong_certs.key(), false, false);
    let wrong_addr: String = wrong_ep.local_addr().unwrap().to_string();
    let wrong_srv: JoinHandle<()> = spawn({
        let ep: Endpoint = wrong_ep.clone();
        async move {
            while let Some(inc) = ep.accept().await {
                drop(inc.await);
            }
        }
    });
    assert_eq!(
        run_http3(make_h3_run(
            wrong_addr.clone(),
            Some(certs.ca()),
            sample_protocol_cases(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    assert!(
        send_one_http3(&wrong_addr, &cases[0], Some(certs.ca()))
            .await
            .is_err()
    );
    wrong_srv.abort();
    wrong_ep.close(0u8.into(), b"done");
    let no_uni_ep: Endpoint = build_test_quic_server(&certs.cert(), &certs.key(), true, false);
    let no_uni_addr: String = no_uni_ep.local_addr().unwrap().to_string();
    let no_uni_srv: JoinHandle<()> = spawn({
        let ep: Endpoint = no_uni_ep.clone();
        async move {
            while let Some(inc) = ep.accept().await {
                if let Ok(conn) = inc.await {
                    conn.close(1u8.into(), b"no-h3");
                }
            }
        }
    });
    assert_eq!(
        run_http3(make_h3_run(
            no_uni_addr.clone(),
            Some(certs.ca()),
            sample_protocol_cases(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    assert!(
        send_one_http3(&no_uni_addr, &cases[0], Some(certs.ca()))
            .await
            .is_err()
    );
    no_uni_srv.abort();
    no_uni_ep.close(0u8.into(), b"done");
    let h3_ep: Endpoint = build_test_quic_server(&certs.cert(), &certs.key(), false, false);
    let h3_addr: String = h3_ep.local_addr().unwrap().to_string();
    let h3_srv: JoinHandle<()> = spawn({
        let ep: Endpoint = h3_ep.clone();
        async move {
            let mut conn_no: usize = 0;
            while let Some(inc) = ep.accept().await {
                conn_no += 1;
                let idx: usize = conn_no;
                spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    let Ok(mut server) = h3::server::builder()
                        .build(h3_quinn::Connection::new(conn.clone()))
                        .await
                    else {
                        return;
                    };
                    let mut req_no: usize = 0;
                    while let Ok(Some(resolver)) = server.accept().await {
                        req_no += 1;
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        while let Ok(Some(_)) = stream.recv_data().await {}
                        if idx == 3 || idx == 4 {
                            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                            conn.close(1u8.into(), b"rst-resp");
                            return;
                        }
                        if idx == 5 || idx == 6 {
                            let mut resp: Response<()> = Response::new(());
                            resp.headers_mut()
                                .insert(CONTENT_LENGTH, HeaderValue::from(100usize));
                            drop(stream.send_response(resp).await);
                            drop(stream.send_data(Bytes::from_static(b"part")).await);
                            sleep(Duration::from_millis(40)).await;
                            conn.close(1u8.into(), b"rst-body");
                            return;
                        }
                        let payload: &[u8] = if idx == 2 && req_no == 1 {
                            b"bad"
                        } else if req_no % 2 == 1 {
                            b"hello hyperlane benchmark"
                        } else {
                            b"hello world"
                        };
                        let mut resp: Response<()> = Response::new(());
                        resp.headers_mut()
                            .insert(CONTENT_LENGTH, HeaderValue::from(payload.len()));
                        drop(stream.send_response(resp).await);
                        drop(stream.send_data(Bytes::copy_from_slice(payload)).await);
                        drop(stream.finish().await);
                    }
                });
            }
        }
    });
    assert_eq!(
        run_http3(make_h3_run(
            h3_addr.clone(),
            Some(certs.ca()),
            Vec::new(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    let h3_ok: ConnStats = run_http3(make_h3_run(
        h3_addr.clone(),
        Some(certs.ca()),
        sample_protocol_cases(),
        250,
        500,
        100,
    ))
    .await;
    assert!(h3_ok.completed >= 1);
    assert!(h3_ok.errors >= 1);
    let h3_rst_resp: ConnStats = run_http3(make_h3_run(
        h3_addr.clone(),
        Some(certs.ca()),
        sample_protocol_cases(),
        0,
        300,
        100,
    ))
    .await;
    assert!(h3_rst_resp.errors >= 1);
    assert!(
        send_one_http3(&h3_addr, &cases[1], Some(certs.ca()))
            .await
            .is_err()
    );
    let h3_rst_body: ConnStats = run_http3(make_h3_run(
        h3_addr.clone(),
        Some(certs.ca()),
        sample_protocol_cases(),
        0,
        300,
        100,
    ))
    .await;
    assert!(h3_rst_body.errors >= 1);
    assert!(
        send_one_http3(&h3_addr, &cases[0], Some(certs.ca()))
            .await
            .is_err()
    );
    assert_eq!(
        run_http3_short(make_h3_run(
            h3_addr.clone(),
            Some(certs.ca()),
            Vec::new(),
            0,
            50,
            100
        ))
        .await
        .completed,
        0
    );
    let h3_short_ok: ConnStats = run_http3_short(make_h3_run(
        h3_addr.clone(),
        Some(certs.ca()),
        vec![
            ProtocolCase {
                bytes: REQUEST_ROOT.as_bytes().to_vec(),
                body: Vec::new(),
                expect_len: 25,
            },
            ProtocolCase {
                bytes: REQUEST_ECHO_HEAD.as_bytes().to_vec(),
                body: BODY_ECHO.as_bytes().to_vec(),
                expect_len: 99,
            },
        ],
        250,
        500,
        200,
    ))
    .await;
    assert!(h3_short_ok.completed >= 1);
    assert!(h3_short_ok.errors >= 1);
    let h3_short_paced: ConnStats = run_http3_short(make_h3_run(
        h3_addr.clone(),
        Some(certs.ca()),
        sample_protocol_cases(),
        0,
        250,
        1,
    ))
    .await;
    assert!(h3_short_paced.completed >= 1);
    let h3_short_err: ConnStats =
        run_http3_short(make_h3_run(h3_addr.clone(), None, cases, 0, 200, 200)).await;
    assert!(h3_short_err.errors >= 1);
    let protocols: [Protocol; 3] = [Protocol::Http1, Protocol::H2c, Protocol::Http3];
    let modes: [Mode; 2] = [Mode::KeepAlive, Mode::Short];
    for protocol in protocols {
        for mode in modes {
            let mut cfg: Config = Config::default();
            cfg.set_address(h3_addr.clone());
            cfg.set_protocol(protocol);
            cfg.set_mode(mode);
            cfg.set_connections(1);
            cfg.set_duration_secs(0);
            cfg.set_warmup_secs(0);
            let outcome: Outcome = run(cfg).await.unwrap();
            assert_eq!(outcome.completed, 0);
        }
    }
    h3_srv.abort();
    h3_ep.close(0u8.into(), b"done");
}
