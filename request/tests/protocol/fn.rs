use super::*;

#[derive(Debug, Deserialize, Eq, PartialEq)]
struct EchoPayload {
    ok: bool,
    count: usize,
}

fn build_test_tls_acceptor(alpn: Vec<Vec<u8>>) -> TlsAcceptor {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(TEST_LEAF_PEM)
        .map(|item: Result<CertificateDer<'static>, _>| item.unwrap())
        .collect();
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(TEST_LEAF_KEY).unwrap();
    let mut cfg: ServerConfig =
        ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    cfg.alpn_protocols = alpn;
    TlsAcceptor::from(Arc::new(cfg))
}

#[tokio::test]
async fn test_h1_keep_alive_pool_reuses_single_connection_async_and_sync() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accepts: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let accepts_srv: Arc<AtomicUsize> = Arc::clone(&accepts);
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                let mut buf: [u8; 1024] = [0u8; 1024];
                let mut acc: Vec<u8> = Vec::new();
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                    while let Some(end) = find_double_crlf(&acc, 0) {
                        acc.drain(..end + 4);
                        let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                        if stream.write_all(resp).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    let url: String = format!("http://{addr}/ping");
    for _ in 0..8usize {
        let mut req: HttpRequest = RequestBuilder::new()
            .get(&url)
            .keep_alive(true)
            .timeout(2000)
            .build();
        let resp: HttpResponse = req.send_async().await.unwrap();
        assert_eq!(resp.get_status_code(), 200);
        assert_eq!(resp.bytes(), b"ok");
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 1usize);
    let url_sync: String = url.clone();
    http_type::tokio::task::spawn_blocking(move || {
        for _ in 0..5usize {
            let mut req: HttpRequest = RequestBuilder::new()
                .get(&url_sync)
                .keep_alive(true)
                .timeout(2000)
                .build();
            let resp: HttpResponse = req.send().unwrap();
            assert_eq!(resp.get_status_code(), 200);
            assert_eq!(resp.bytes(), b"ok");
        }
    })
    .await
    .unwrap();
    assert_eq!(accepts.load(Ordering::SeqCst), 2usize);
    server.abort();
}

#[tokio::test]
async fn test_h1_keep_alive_transparently_redials_stale_pooled_connection() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accepts: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let accepts_srv: Arc<AtomicUsize> = Arc::clone(&accepts);
    let server: JoinHandle<()> = spawn(async move {
        for index in 0..2usize {
            let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
                listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf: [u8; 512] = [0u8; 512];
            let _: usize = stream.read(&mut buf).await.unwrap();
            let body: String = format!("hit-{index}");
            let resp: String = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let url: String = format!("http://{addr}/stale");
    let mut first: HttpRequest = RequestBuilder::new()
        .get(&url)
        .keep_alive(true)
        .timeout(2000)
        .build();
    let r1: HttpResponse = first.send_async().await.unwrap();
    assert_eq!(r1.bytes(), b"hit-0");
    sleep(Duration::from_millis(20)).await;
    let mut second: HttpRequest = RequestBuilder::new()
        .get(&url)
        .keep_alive(true)
        .timeout(2000)
        .build();
    let r2: HttpResponse = second.send_async().await.unwrap();
    assert_eq!(r2.bytes(), b"hit-1");
    assert_eq!(accepts.load(Ordering::SeqCst), 2usize);
    server.await.unwrap();
}

#[tokio::test]
async fn test_h2c_multiplexed_client_and_connection_reuse() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accepts: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let accepts_srv: Arc<AtomicUsize> = Arc::clone(&accepts);
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                let Ok(mut conn) = h2::server::handshake(tcp).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let uri_text: String = req.uri().to_string();
                    let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _: Result<(), h2::Error> = send.send_data(Bytes::from(uri_text), true);
                    }
                }
            });
        }
    });
    let mut warm: HttpRequest = RequestBuilder::new()
        .get(format!("http://{addr}/item?id=0"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .build();
    let warm_resp: HttpResponse = warm.send_async().await.unwrap();
    assert_eq!(warm_resp.get_status_code(), 200);
    assert_eq!(*warm_resp.get_version(), HttpVersion::Http2);
    assert!(warm_resp.text().contains("id=0"));
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    for id in 1..=12usize {
        let url: String = format!("http://{addr}/item?id={id}");
        handles.push(spawn(async move {
            let mut req: HttpRequest = RequestBuilder::new()
                .get(url)
                .http2_only()
                .keep_alive(true)
                .timeout(3000)
                .build();
            let resp: HttpResponse = req.send_async().await.unwrap();
            assert_eq!(resp.get_status_code(), 200);
            assert!(resp.text().contains(&format!("id={id}")));
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 1usize);
    server.abort();
}

#[tokio::test]
async fn test_https_h1_and_h2_with_custom_root_cert_pem() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let mut bad_builder: RequestBuilder = RequestBuilder::new();
    assert!(bad_builder.root_cert_pem(b"not-a-valid-pem").is_err());
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let acceptor: TlsAcceptor = build_test_tls_acceptor(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc: TlsAcceptor = acceptor.clone();
            spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let is_h2: bool = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                if is_h2 {
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((_, mut respond))) = conn.accept().await {
                        let resp: Response<()> = Response::builder()
                            .status(200)
                            .header("x-proto", "h2-tls")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _: Result<(), h2::Error> = send
                                .send_data(Bytes::from_static(b"{\"ok\":true,\"count\":2}"), true);
                        }
                    }
                } else {
                    let mut buf: [u8; 1024] = [0u8; 1024];
                    let _: usize = tls.read(&mut buf).await.unwrap_or(0);
                    let wire: &[u8] = b"HTTP/1.1 200 OK\r\nX-Proto: h1-tls\r\nContent-Length: 21\r\n\r\n{\"ok\":true,\"count\":1}";
                    let _: Result<(), io::Error> = tls.write_all(wire).await;
                }
            });
        }
    });
    let url: String = format!("https://127.0.0.1:{}/tls", addr.port());
    let mut untrusted: HttpRequest = RequestBuilder::new().get(&url).timeout(2000).build();
    assert!(untrusted.send_async().await.is_err());
    let mut h1_builder: RequestBuilder = RequestBuilder::new();
    let mut h1_req: HttpRequest = h1_builder
        .get(&url)
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .build();
    let h1_resp: HttpResponse = h1_req.send_async().await.unwrap();
    assert_eq!(h1_resp.get_status_code(), 200);
    assert_eq!(h1_resp.get_header("x-proto"), Some("h1-tls"));
    let h1_json: EchoPayload = h1_resp.json().unwrap();
    assert_eq!(h1_json, EchoPayload { ok: true, count: 1 });
    let mut h2_builder: RequestBuilder = RequestBuilder::new();
    let mut h2_req: HttpRequest = h2_builder
        .get(&url)
        .http2_only()
        .keep_alive(true)
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .build();
    let h2_resp: HttpResponse = h2_req.send_async().await.unwrap();
    assert_eq!(h2_resp.get_status_code(), 200);
    assert_eq!(*h2_resp.get_version(), HttpVersion::Http2);
    assert_eq!(h2_resp.get_header("x-proto"), Some("h2-tls"));
    let h2_json: EchoPayload = h2_resp.json().unwrap();
    assert_eq!(h2_json, EchoPayload { ok: true, count: 2 });
    server.abort();
}

#[tokio::test]
async fn test_retry_idempotent_get_recovers_from_503_and_post_does_not_retry() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let hits: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let hits_srv: Arc<AtomicUsize> = Arc::clone(&hits);
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let current: usize = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let mut buf: [u8; 512] = [0u8; 512];
            let _: usize = stream.read(&mut buf).await.unwrap_or(0);
            let resp: &[u8] = if current < 3 || current == 4 {
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            };
            let _: Result<(), io::Error> = stream.write_all(resp).await;
            let _: Result<(), io::Error> = stream.shutdown().await;
        }
    });
    let url: String = format!("http://{addr}/retry");
    let mut get_req: HttpRequest = RequestBuilder::new()
        .get(&url)
        .retry(3)
        .timeout(3000)
        .build();
    let get_resp: HttpResponse = get_req.send_async().await.unwrap();
    assert_eq!(get_resp.get_status_code(), 200);
    assert_eq!(hits.load(Ordering::SeqCst), 3usize);
    let mut post_req: HttpRequest = RequestBuilder::new()
        .post(&url)
        .body_text("order")
        .retry(3)
        .timeout(3000)
        .build();
    let post_resp: HttpResponse = post_req.send_async().await.unwrap();
    assert_eq!(post_resp.get_status_code(), 503);
    assert!(post_resp.is_server_error());
    assert_eq!(hits.load(Ordering::SeqCst), 4usize);
    server.abort();
}

#[test]
fn test_builder_extended_methods_query_auth_cookie_form_and_multipart() {
    let mut b1: RequestBuilder = RequestBuilder::new();
    let put_req: HttpRequest = b1
        .put("http://api.test/items#frag")
        .query("a", "hello world")
        .query_pairs([("k", "1+2"), ("empty", "")])
        .bearer_auth("tok-123")
        .cookie("sid", "abc")
        .cookie("theme", "dark")
        .connect_timeout(500)
        .retry(2)
        .keep_alive(true)
        .build();
    assert_eq!(put_req.get_method(), Method::Put);
    assert_eq!(
        put_req.get_url(),
        "http://api.test/items?a=hello%20world&k=1%2B2&empty=#frag"
    );
    assert_eq!(
        put_req
            .get_headers()
            .get("authorization")
            .map(String::as_str),
        Some("Bearer tok-123")
    );
    assert_eq!(
        put_req.get_headers().get("cookie").map(String::as_str),
        Some("sid=abc; theme=dark")
    );
    assert_eq!(put_req.get_config().get_connect_timeout(), 500u64);
    assert_eq!(put_req.get_config().get_max_retries(), 2usize);
    assert!(put_req.get_config().get_keep_alive());
    let mut b2: RequestBuilder = RequestBuilder::new();
    let del_req: HttpRequest = b2
        .delete("http://api.test/1")
        .basic_auth("alice", "s3cr3t")
        .build();
    assert_eq!(del_req.get_method(), Method::Delete);
    assert_eq!(
        del_req
            .get_headers()
            .get("authorization")
            .map(String::as_str),
        Some("Basic YWxpY2U6czNjcjN0")
    );
    let mut b3: RequestBuilder = RequestBuilder::new();
    let patch_req: HttpRequest = b3
        .patch("http://api.test/form")
        .body_form([("name", "a&b"), ("city", "sh")])
        .build();
    assert_eq!(patch_req.get_method(), Method::Patch);
    assert_eq!(
        patch_req
            .get_headers()
            .get("content-type")
            .map(String::as_str),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(patch_req.get_body().as_str(), Some("name=a%26b&city=sh"));
    let mut b4: RequestBuilder = RequestBuilder::new();
    let parts: Vec<BodyPart> = vec![
        BodyPart::new(
            "field".to_owned(),
            String::new(),
            String::new(),
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            b"value-1".to_vec(),
        ),
        BodyPart::new(
            "upload".to_owned(),
            "report.txt".to_owned(),
            "text/plain".to_owned(),
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            b"file-bytes".to_vec(),
        ),
    ];
    let mp_req: HttpRequest = b4
        .post("http://api.test/upload")
        .body_multipart(&parts)
        .build();
    let ct: &str = mp_req.get_headers().get("content-type").unwrap();
    let boundary: String = MultipartFormData::get_boundary(ct).unwrap();
    let parsed: Vec<BodyPart> =
        MultipartFormData::parse(mp_req.get_body().as_slice(), &boundary).unwrap();
    assert_eq!(parsed.len(), 2usize);
    assert_eq!(
        MultipartFormData::try_get_part_text(&parsed, "field").as_deref(),
        Some("value-1")
    );
    let file_part: &BodyPart = MultipartFormData::try_get_part(&parsed, "upload").unwrap();
    assert_eq!(
        file_part.try_get_file_name().map(String::as_str),
        Some("report.txt")
    );
    assert_eq!(file_part.try_get_data(), Some(b"file-bytes".as_slice()));
    let mut b5: RequestBuilder = RequestBuilder::new();
    assert_eq!(
        b5.head("http://api.test/h").build().get_method(),
        Method::Head
    );
    let mut b6: RequestBuilder = RequestBuilder::new();
    assert_eq!(
        b6.options("http://api.test/o").build().get_method(),
        Method::Options
    );
    let err_resp: HttpResponse = HttpResponse::from_bytes(
        b"HTTP/1.1 404 Not Found\r\nSet-Cookie: sid=xyz; Path=/\r\n\r\nmissing",
    );
    assert!(err_resp.is_client_error());
    assert!(!err_resp.is_server_error());
    let cookies: HashMapXxHash3_64<String, String> = err_resp.try_get_cookies().unwrap();
    assert_eq!(cookies.get("sid").map(String::as_str), Some("xyz"));
}

#[tokio::test]
async fn test_security_redirect_strips_credentials_rewrites_post_and_blocks_loops() {
    let target_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr: SocketAddr = target_listener.local_addr().unwrap();
    let origin_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr: SocketAddr = origin_listener.local_addr().unwrap();
    let origin_srv: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            origin_listener.accept().await.unwrap();
        let mut buf: [u8; 1024] = [0u8; 1024];
        let _: usize = stream.read(&mut buf).await.unwrap();
        let resp: String = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/dest\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
    });
    let target_srv: JoinHandle<String> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            target_listener.accept().await.unwrap();
        let mut buf: [u8; 1024] = [0u8; 1024];
        let n: usize = stream.read(&mut buf).await.unwrap();
        let req_text: String = String::from_utf8_lossy(&buf[..n]).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
            .await
            .unwrap();
        req_text
    });
    let mut req: HttpRequest = RequestBuilder::new()
        .post(format!("http://{origin_addr}/start"))
        .bearer_auth("secret-token")
        .cookie("session", "top-secret")
        .body_text("sensitive-body")
        .redirect()
        .max_redirect_times(3)
        .timeout(3000)
        .build();
    let resp: HttpResponse = req.send_async().await.unwrap();
    assert_eq!(resp.get_status_code(), 200);
    assert_eq!(resp.bytes(), b"done");
    let captured: String = target_srv.await.unwrap();
    origin_srv.await.unwrap();
    assert!(captured.starts_with("GET /dest HTTP/1.1\r\n"));
    assert!(!captured.to_ascii_lowercase().contains("authorization:"));
    assert!(!captured.to_ascii_lowercase().contains("cookie:"));
    assert!(!captured.contains("sensitive-body"));
    let loop_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let loop_addr: SocketAddr = loop_listener.local_addr().unwrap();
    let loop_url: String = format!("http://{loop_addr}/self");
    let loop_url_srv: String = loop_url.clone();
    let loop_srv: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            loop_listener.accept().await.unwrap();
        let mut buf: [u8; 512] = [0u8; 512];
        let _: usize = stream.read(&mut buf).await.unwrap();
        let resp: String = format!(
            "HTTP/1.1 301 Moved Permanently\r\nLocation: {loop_url_srv}\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
    });
    let mut loop_req: HttpRequest = RequestBuilder::new()
        .get(&loop_url)
        .redirect()
        .max_redirect_times(5)
        .timeout(2000)
        .build();
    assert!(loop_req.send_async().await.is_err());
    loop_srv.await.unwrap();
}

#[tokio::test]
async fn test_security_async_timeout_interim_cap_and_proxy_hardening() {
    let slow_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr: SocketAddr = slow_listener.local_addr().unwrap();
    let slow_srv: JoinHandle<()> = spawn(async move {
        let (_stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            slow_listener.accept().await.unwrap();
        sleep(Duration::from_secs(2)).await;
    });
    let mut timeout_req: HttpRequest = RequestBuilder::new()
        .get(format!("http://{slow_addr}/slow"))
        .timeout(100)
        .build();
    assert!(matches!(
        timeout_req.send_async().await,
        Err(RequestError::ReadTimeout(_))
    ));
    slow_srv.abort();
    let interim_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let interim_addr: SocketAddr = interim_listener.local_addr().unwrap();
    let interim_srv: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            interim_listener.accept().await.unwrap();
        let mut buf: [u8; 512] = [0u8; 512];
        let _: usize = stream.read(&mut buf).await.unwrap();
        let mut wire: Vec<u8> = Vec::new();
        for _ in 0..20usize {
            wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _: Result<(), io::Error> = stream.write_all(&wire).await;
    });
    let mut interim_req: HttpRequest = RequestBuilder::new()
        .get(format!("http://{interim_addr}/many-1xx"))
        .header("x-id", "1")
        .timeout(2000)
        .build();
    assert!(interim_req.send_async().await.is_err());
    interim_srv.await.unwrap();
    let mut bad_connect: HttpRequest = RequestBuilder::new()
        .get("http://example.com/")
        .proxy(Proxy::http("127.0.0.1", 9).auth("bad:user", "pass"))
        .build();
    assert!(bad_connect.send_async().await.is_err());
    let mut bad_socks: HttpRequest = RequestBuilder::new()
        .get("http://example.com/")
        .proxy(Proxy::socks5("127.0.0.1", 9).auth("u".repeat(300), "pass"))
        .build();
    assert!(bad_socks.send_async().await.is_err());
    let mut bad_method: HttpRequest = RequestBuilder::new()
        .method(Method::Unknown("GET\r\nInjected: 1".to_owned()))
        .url("http://127.0.0.1:9/")
        .build();
    assert!(bad_method.send_async().await.is_err());
    let mut bad_ver: HttpRequest = HttpRequest::get("http://127.0.0.1:9/");
    bad_ver
        .get_mut_config()
        .set_http_version(HttpVersion::Unknown("HTTP/1.1\r\nX: y".to_owned()));
    assert!(bad_ver.send_async().await.is_err());
}

#[tokio::test]
async fn test_h1_pool_removes_drained_and_expired_keys() {
    let roots: RootCertStore = RootCertStore::empty();
    let root_fp: u64 = compute_root_cert_fingerprint(&roots);
    let async_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let async_addr: SocketAddr = async_listener.local_addr().unwrap();
    let async_port: u16 = async_addr.port();
    let async_accept: JoinHandle<()> = spawn(async move {
        let _: bool = async_listener.accept().await.is_ok();
        let _: bool = async_listener.accept().await.is_ok();
    });
    let async_stream: AsyncClientTransport = AsyncClientTransport::Tcp(
        http_type::tokio::net::TcpStream::connect(async_addr)
            .await
            .unwrap(),
    );
    put_async_h1_conn(
        false,
        "drain-async.invalid",
        async_port,
        None,
        root_fp,
        AsyncH1Conn {
            stream: async_stream,
            read_buf: Vec::new(),
        },
    );
    assert!(ASYNC_H1_POOL.get().unwrap().contains_port(async_port));
    assert!(take_async_h1_conn(false, "drain-async.invalid", async_port, None, root_fp).is_some());
    assert!(!ASYNC_H1_POOL.get().unwrap().contains_port(async_port));
    let expired_async: AsyncClientTransport = AsyncClientTransport::Tcp(
        http_type::tokio::net::TcpStream::connect(async_addr)
            .await
            .unwrap(),
    );
    let expired_key_async: PoolKey =
        make_pool_key(false, "expired-async.invalid", async_port, None, root_fp, 0);
    ASYNC_H1_POOL
        .get_or_init(StripedH1Pool::new)
        .insert_for_test(
            expired_key_async,
            PooledAsyncConn {
                stream: AsyncH1Conn {
                    stream: expired_async,
                    read_buf: Vec::new(),
                },
                idle_since: Instant::now() - Duration::from_secs(POOL_IDLE_TTL_SECS + 5),
            },
        );
    assert!(
        take_async_h1_conn(false, "expired-async.invalid", async_port, None, root_fp).is_none()
    );
    assert!(!ASYNC_H1_POOL.get().unwrap().contains_port(async_port));
    async_accept.abort();
    let sync_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sync_addr: SocketAddr = sync_listener.local_addr().unwrap();
    let sync_port: u16 = sync_addr.port();
    let sync_stream: SyncClientTransport =
        SyncClientTransport::Tcp(TcpStream::connect(sync_addr).unwrap());
    put_sync_h1_conn(
        false,
        "drain-sync.invalid",
        sync_port,
        None,
        root_fp,
        500,
        SyncH1Conn {
            stream: sync_stream,
            read_buf: Vec::new(),
        },
    );
    assert!(SYNC_H1_POOL.get().unwrap().contains_port(sync_port));
    assert!(
        take_sync_h1_conn(false, "drain-sync.invalid", sync_port, None, root_fp, 500).is_some()
    );
    assert!(!SYNC_H1_POOL.get().unwrap().contains_port(sync_port));
    let expired_sync: SyncClientTransport =
        SyncClientTransport::Tcp(TcpStream::connect(sync_addr).unwrap());
    let expired_key_sync: PoolKey =
        make_pool_key(false, "expired-sync.invalid", sync_port, None, root_fp, 500);
    SYNC_H1_POOL
        .get_or_init(StripedH1Pool::new)
        .insert_for_test(
            expired_key_sync,
            PooledSyncConn {
                stream: SyncH1Conn {
                    stream: expired_sync,
                    read_buf: Vec::new(),
                },
                idle_since: Instant::now() - Duration::from_secs(POOL_IDLE_TTL_SECS + 5),
            },
        );
    assert!(
        take_sync_h1_conn(false, "expired-sync.invalid", sync_port, None, root_fp, 500).is_none()
    );
    assert!(!SYNC_H1_POOL.get().unwrap().contains_port(sync_port));
}

#[test]
fn test_parse_url_fast_delegates_non_canonical_hosts_to_whatwg_parser() {
    let hex_ipv4_urls: [&str; 3] = [
        "http://0x7f.0.0.1/",
        "http://0x7f000001/",
        "http://127.0.0.0x1/",
    ];
    for url in hex_ipv4_urls {
        assert!(parse_url_fast(url).is_none());
        let parsed: HttpUrlComponents = HttpUrlComponents::parse(url).unwrap();
        assert_eq!(parsed.get_host().as_deref(), Some("127.0.0.1"));
    }
    let invalid_urls: [&str; 4] = [
        "http://foo.123/",
        "http://foo.0x1/",
        "http://xn--invalid---/",
        "http://sub.xn--invalid---.com/",
    ];
    for url in invalid_urls {
        assert!(parse_url_fast(url).is_none());
        assert!(HttpUrlComponents::parse(url).is_err());
    }
    assert!(parse_url_fast("http://example.com/a/%2e%2e/b").is_none());
    let fast_ip: FastUrlParts<'_> = parse_url_fast("http://127.0.0.1:8080/ping?a=1").unwrap();
    assert!(!fast_ip.is_https);
    assert_eq!(fast_ip.host, "127.0.0.1");
    assert_eq!(fast_ip.port, 8080);
    assert_eq!(fast_ip.path, "/ping");
    assert_eq!(fast_ip.query, "a=1");
    let fast_dns: FastUrlParts<'_> = parse_url_fast("https://123.example.com/v1/items").unwrap();
    assert!(fast_dns.is_https);
    assert_eq!(fast_dns.host, "123.example.com");
    assert_eq!(fast_dns.port, 443);
    assert_eq!(fast_dns.path, "/v1/items");
    assert_eq!(fast_dns.query, "");
}

#[tokio::test]
async fn test_rfc9110_host_port_and_explicit_connection_close() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let port: u16 = addr.port();
    let server: JoinHandle<String> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            listener.accept().await.unwrap();
        let mut buf: [u8; 1024] = [0u8; 1024];
        let n: usize = stream.read(&mut buf).await.unwrap();
        let wire: String = String::from_utf8_lossy(&buf[..n]).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        wire
    });
    let resp: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/check"))
        .keep_alive(false)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(resp.get_status_code(), 200);
    assert_eq!(resp.text_strict().unwrap(), "ok");
    let captured: String = server.await.unwrap().to_ascii_lowercase();
    let expected_host: String = format!("host: 127.0.0.1:{port}\r\n");
    assert!(captured.contains(&expected_host));
    assert!(captured.contains("connection: close\r\n"));
}

#[tokio::test]
async fn test_redirect_non_mutating_reuse_and_dot_segment_normalization() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<Vec<String>> = spawn(async move {
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..4usize {
            let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
                listener.accept().await.unwrap();
            let mut buf: [u8; 1024] = [0u8; 1024];
            let n: usize = stream.read(&mut buf).await.unwrap();
            let req_text: String = String::from_utf8_lossy(&buf[..n]).into_owned();
            let first_line: String = req_text.lines().next().unwrap_or_default().to_owned();
            seen.push(first_line.clone());
            if first_line.starts_with("POST /a/b/start ") {
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: ../c/./final#frag\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await
                    .unwrap();
            } else {
                assert!(!req_text.to_ascii_lowercase().contains("content-encoding:"));
                assert!(!req_text.to_ascii_lowercase().contains("transfer-encoding:"));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nreached")
                    .await
                    .unwrap();
            }
        }
        seen
    });
    let mut req: HttpRequest = RequestBuilder::new()
        .post(format!("http://{addr}/a/b/start"))
        .header("Content-Encoding", "gzip")
        .body_text("payload")
        .redirect()
        .max_redirect_times(3)
        .timeout(2000)
        .build();
    let first: HttpResponse = req.send_async().await.unwrap();
    assert_eq!(first.text_strict().unwrap(), "reached");
    let second: HttpResponse = req.send_async().await.unwrap();
    assert_eq!(second.text_strict().unwrap(), "reached");
    assert_eq!(req.get_method(), Method::Post);
    assert!(req.get_url().ends_with("/a/b/start"));
    let seen: Vec<String> = server.await.unwrap();
    assert_eq!(seen.len(), 4);
    assert!(seen[1].starts_with("GET /a/c/final "));
    assert!(seen[3].starts_with("GET /a/c/final "));
}

#[tokio::test]
async fn test_h2_large_body_flow_controlled_streaming() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let received_bytes: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let received_srv: Arc<AtomicUsize> = Arc::clone(&received_bytes);
    let server: JoinHandle<()> = spawn(async move {
        let (tcp, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            listener.accept().await.unwrap();
        let mut conn: Connection<net::TcpStream, Bytes> = h2::server::handshake(tcp).await.unwrap();
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let counter: Arc<AtomicUsize> = Arc::clone(&received_srv);
            spawn(async move {
                let mut recv: RecvStream = req.into_body();
                let mut total: usize = 0;
                while let Some(chunk) = recv.data().await {
                    let bytes: Bytes = chunk.unwrap();
                    total += bytes.len();
                    recv.flow_control().release_capacity(bytes.len()).unwrap();
                }
                counter.store(total, Ordering::SeqCst);
                let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                if let Ok(mut send) = respond.send_response(resp, false) {
                    let _: Result<(), h2::Error> =
                        send.send_data(Bytes::from(total.to_string()), true);
                }
            });
        }
    });
    let payload: Vec<u8> = vec![b'Z'; 131_072];
    let resp: HttpResponse = RequestBuilder::new()
        .post(format!("http://{addr}/upload"))
        .http2_only()
        .keep_alive(false)
        .body(payload)
        .timeout(5000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(resp.get_status_code(), 200);
    assert_eq!(resp.text_strict().unwrap(), "131072");
    assert_eq!(received_bytes.load(Ordering::SeqCst), 131_072);
    server.abort();
}

#[tokio::test]
async fn test_http_client_dx_try_body_json_and_response_helpers() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            listener.accept().await.unwrap();
        let mut buf: [u8; 2048] = [0u8; 2048];
        for idx in 0..2usize {
            let n: usize = stream.read(&mut buf).await.unwrap();
            let text: String = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(text.contains("authorization: bearer tok-123"));
            assert!(text.contains("x-app: demo"));
            if idx == 0 {
                assert!(text.contains("content-type: application/json"));
                let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 21\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; HttpOnly\r\n\r\n{\"ok\":true,\"count\":7}";
                stream.write_all(resp).await.unwrap();
            } else {
                let resp: &[u8] = b"HTTP/1.1 404 Not Found\r\nLocation: /fallback\r\nContent-Length: 4\r\n\r\nnope";
                stream.write_all(resp).await.unwrap();
            }
        }
    });
    let client: HttpClient = HttpClient::builder()
        .base_url(format!("http://{addr}/api"))
        .bearer_auth("tok-123")
        .default_header("X-App", "demo")
        .timeout(3000)
        .build();
    let mut post_builder: RequestBuilder = client.post("/items");
    post_builder
        .try_body_json(&json!({"ok": true, "count": 7}))
        .unwrap();
    let ok_resp: HttpResponse = post_builder
        .send_async()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert!(!ok_resp.is_informational());
    assert_eq!(ok_resp.content_type(), Some("application/json"));
    assert_eq!(ok_resp.content_length(), Some(21));
    let raw_cookies: Vec<&str> = ok_resp.set_cookies();
    assert_eq!(raw_cookies.len(), 2);
    let parsed_cookies: HashMapXxHash3_64<String, String> = ok_resp.try_get_cookies().unwrap();
    assert_eq!(parsed_cookies.get("a").map(String::as_str), Some("1"));
    assert_eq!(parsed_cookies.get("b").map(String::as_str), Some("2"));
    let parsed_json: EchoPayload = ok_resp.json().unwrap();
    assert_eq!(parsed_json, EchoPayload { ok: true, count: 7 });
    let err_resp: HttpResponse = client.get("/missing").send_async().await.unwrap();
    assert_eq!(err_resp.location(), Some("/fallback"));
    assert!(err_resp.error_for_status().is_err());
    server.await.unwrap();
}

#[tokio::test]
async fn test_sync_trickle_read_enforces_overall_deadline() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            listener.accept().await.unwrap();
        let mut buf: [u8; 512] = [0u8; 512];
        let _: usize = stream.read(&mut buf).await.unwrap();
        let _: Result<(), io::Error> = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            .await;
        for _ in 0..10usize {
            sleep(Duration::from_millis(40)).await;
            if stream.write_all(b"x").await.is_err() {
                break;
            }
        }
    });
    let url: String = format!("http://{addr}/trickle");
    let res: Result<HttpResponse, RequestError> =
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new().get(url).timeout(150).send()
        })
        .await
        .unwrap();
    assert!(matches!(res, Err(RequestError::ReadTimeout(_))));
    server.abort();
}

#[tokio::test]
async fn test_tls_client_transports_read_write_flush_shutdown_and_timeout() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let acceptor: TlsAcceptor = build_test_tls_acceptor(vec![b"http/1.1".to_vec()]);
    let server: JoinHandle<()> = spawn(async move {
        for _ in 0..2usize {
            let (tcp, _): (http_type::tokio::net::TcpStream, SocketAddr) =
                listener.accept().await.unwrap();
            let mut tls: server::TlsStream<net::TcpStream> = acceptor.accept(tcp).await.unwrap();
            let mut buf: [u8; 4] = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
            tls.flush().await.unwrap();
            let _: Result<(), io::Error> = tls.shutdown().await;
        }
    });
    let mut root_slot: Option<Arc<CachedRootStore>> = None;
    let _: usize = add_pem_certs_to_cached_store(&mut root_slot, TEST_CA_PEM).unwrap();
    let cfg: Arc<ClientConfig> = resolve_tls_client_config(root_slot.as_deref(), false);
    let tcp1: http_type::tokio::net::TcpStream = http_type::tokio::net::TcpStream::connect(addr)
        .await
        .unwrap();
    let connector: TlsConnector = TlsConnector::from(Arc::clone(&cfg));
    let dns1: ServerName<'static> = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
    let tls1: TlsStream<http_type::tokio::net::TcpStream> =
        connector.connect(dns1, tcp1).await.unwrap();
    let mut async_tls: AsyncClientTransport = AsyncClientTransport::Tls(Box::new(tls1));
    async_tls.write_all(b"ping").await.unwrap();
    async_tls.flush().await.unwrap();
    let mut reply1: [u8; 4] = [0u8; 4];
    async_tls.read_exact(&mut reply1).await.unwrap();
    assert_eq!(&reply1, b"ping");
    async_tls.shutdown().await.unwrap();
    let cfg_sync: Arc<ClientConfig> = Arc::clone(&cfg);
    let sync_reply: [u8; 4] = http_type::tokio::task::spawn_blocking(move || {
        let tcp2: TcpStream = TcpStream::connect(addr).unwrap();
        let dns2: ServerName<'static> = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
        let session: ClientConnection = ClientConnection::new(cfg_sync, dns2).unwrap();
        let mut sync_tls: SyncClientTransport =
            SyncClientTransport::Tls(Box::new(StreamOwned::new(session, tcp2)));
        sync_tls.set_read_timeout(Some(Duration::from_secs(2)));
        sync_tls.write_all(b"pong").unwrap();
        sync_tls.flush().unwrap();
        let mut out: [u8; 4] = [0u8; 4];
        sync_tls.read_exact(&mut out).unwrap();
        out
    })
    .await
    .unwrap();
    assert_eq!(&sync_reply, b"pong");
    server.await.unwrap();
    let plain_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr: SocketAddr = plain_listener.local_addr().unwrap();
    let plain_client: TcpStream = TcpStream::connect(plain_addr).unwrap();
    let mut sync_tcp: SyncClientTransport = SyncClientTransport::Tcp(plain_client);
    sync_tcp.flush().unwrap();
}

#[test]
fn test_protocol_multipart_url_fast_wire_keep_alive_and_retry_helpers() {
    let parts: Vec<BodyPart> = vec![
        BodyPart::new(
            "a\"b\rc\nd".to_owned(),
            "f\"1\r\n.txt".to_owned(),
            "text/plain\r\nX-Inject: 1".to_owned(),
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            b"ok".to_vec(),
        ),
        BodyPart::default(),
    ];
    let (ct, body): (String, Vec<u8>) = encode_multipart_parts(&parts);
    assert!(ct.starts_with("multipart/form-data; boundary="));
    let body_text: String = String::from_utf8(body).unwrap();
    assert!(body_text.contains("name=\"a_b_c_d\""));
    assert!(body_text.contains("filename=\"f_1__.txt\""));
    assert!(!body_text.contains("X-Inject"));
    for fallback_url in [
        "http://a.test:/",
        "http://a.test:ab/",
        "http://a.test:0/",
        "http://.a/",
        "http://a./",
        "http://-a/",
        "http://a-/",
        "http://a..b/",
        "http://a-.b/",
        "http://a.-b/",
        "http://999.0.0.1/",
        "http://127.0.0.01/",
        "http://sub.xn--a.com/",
        "http://example.com/a<b",
        "http://example.com/a b",
        "http://example.com/a/./b",
        "http://example.com/?a<b",
        "http://example.com/?a b",
    ] {
        assert!(parse_url_fast(fallback_url).is_none(), "{fallback_url}");
    }
    let fast_bare: FastUrlParts<'_> = parse_url_fast("http://example.com").unwrap();
    assert_eq!(fast_bare.port, 80);
    assert_eq!(fast_bare.path, "/");
    let mut req_empty: HttpRequest = RequestBuilder::new()
        .post("http://[::1]/p?q=1")
        .keep_alive(true)
        .body_text("abc")
        .build();
    let mut wire: Vec<u8> = Vec::new();
    let ipv6_target: FastUrlParts<'_> = FastUrlParts {
        is_https: false,
        host: "::1",
        port: 80,
        path: "/p",
        query: "q=1",
    };
    build_wire_request_parts_into(
        &req_empty,
        &ipv6_target,
        "POST",
        false,
        "HTTP/1.1",
        &mut wire,
    );
    let wire_str: String = String::from_utf8(wire.clone()).unwrap();
    assert!(wire_str.contains("POST /p?q=1 HTTP/1.1\r\n"));
    assert!(wire_str.contains("host: [::1]\r\n"));
    assert!(wire_str.contains("content-length: 3\r\n"));
    req_empty.get_mut_config().set_keep_alive(false);
    let https_default_target: FastUrlParts<'_> = FastUrlParts {
        is_https: true,
        host: "example.com",
        port: 443,
        path: "/",
        query: "",
    };
    build_wire_request_parts_into(
        &req_empty,
        &https_default_target,
        "HEAD",
        true,
        "HTTP/1.1",
        &mut wire,
    );
    let mut req_all_hdrs: HttpRequest = RequestBuilder::new()
        .get("http://example.com/")
        .header("Host", "custom.test")
        .header("Content-Length", "0")
        .header("Accept", "text/plain")
        .header("User-Agent", "agent")
        .header("Connection", "keep-alive")
        .keep_alive(true)
        .build();
    let mut wire_all: Vec<u8> = Vec::new();
    build_wire_request_parts_into(
        &req_all_hdrs,
        &https_default_target,
        "GET",
        false,
        "HTTP/1.1",
        &mut wire_all,
    );
    assert!(!request_disables_keep_alive(&req_all_hdrs));
    req_all_hdrs.set_header("Connection", "upgrade, close");
    assert!(request_disables_keep_alive(&req_all_hdrs));
    let mut req_one_hdr: HttpRequest = RequestBuilder::new()
        .post("https://[::1]/p?x=1")
        .header("X-Custom", "1")
        .keep_alive(true)
        .build();
    let mut wire_one: Vec<u8> = Vec::new();
    let ipv6_https_target: FastUrlParts<'_> = FastUrlParts {
        is_https: true,
        host: "::1",
        port: 443,
        path: "/p",
        query: "x=1",
    };
    build_wire_request_parts_into(
        &req_one_hdr,
        &ipv6_https_target,
        "POST",
        false,
        "HTTP/1.1",
        &mut wire_one,
    );
    let wire_one_str: String = String::from_utf8(wire_one).unwrap();
    assert!(wire_one_str.contains("host: [::1]\r\n"));
    assert!(wire_one_str.contains("connection: keep-alive\r\n"));
    let https_custom_port_target: FastUrlParts<'_> = FastUrlParts {
        is_https: true,
        host: "example.com",
        port: 8443,
        path: "/p",
        query: "",
    };
    let mut wire_https_custom: Vec<u8> = Vec::new();
    build_wire_request_parts_into(
        &req_one_hdr,
        &https_custom_port_target,
        "POST",
        false,
        "HTTP/1.1",
        &mut wire_https_custom,
    );
    assert!(
        String::from_utf8(wire_https_custom)
            .unwrap()
            .contains("host: example.com:8443\r\n")
    );
    let http_custom_port_target: FastUrlParts<'_> = FastUrlParts {
        is_https: false,
        host: "example.com",
        port: 8080,
        path: "/p",
        query: "",
    };
    let mut wire_http_custom: Vec<u8> = Vec::new();
    build_wire_request_parts_into(
        &req_one_hdr,
        &http_custom_port_target,
        "POST",
        false,
        "HTTP/1.1",
        &mut wire_http_custom,
    );
    assert!(
        String::from_utf8(wire_http_custom)
            .unwrap()
            .contains("host: example.com:8080\r\n")
    );
    req_one_hdr.get_mut_config().set_keep_alive(false);
    req_one_hdr.set_body(Body::from_bytes("hi"));
    let mut wire_http_def: Vec<u8> = Vec::new();
    let http_def_target: FastUrlParts<'_> = FastUrlParts {
        is_https: false,
        host: "example.com",
        port: 80,
        path: "/p",
        query: "",
    };
    build_wire_request_parts_into(
        &req_one_hdr,
        &http_def_target,
        "POST",
        false,
        "HTTP/1.1",
        &mut wire_http_def,
    );
    let wire_http_str: String = String::from_utf8(wire_http_def).unwrap();
    assert!(wire_http_str.contains("host: example.com\r\n"));
    assert!(wire_http_str.contains("connection: close\r\n"));
    assert!(wire_http_str.ends_with("\r\n\r\nhi"));
    assert!(is_retryable_error(&RequestError::ReadTimeout(
        HttpStatus::RequestTimeout
    )));
    assert!(is_retryable_error(
        &RequestError::HttpRequestPartsInsufficient(HttpStatus::BadRequest)
    ));
    assert!(is_retryable_error(&RequestError::Request(
        "connection reset".to_owned()
    )));
    assert!(!is_retryable_error(&RequestError::Request(
        INVALID_REQUEST_HEADER.to_owned()
    )));
    assert!(!is_retryable_error(&RequestError::InvalidUrl(
        HttpStatus::BadRequest
    )));
    let r429: HttpResponse =
        HttpResponse::from_bytes(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\n\r\n");
    assert_eq!(
        retry_delay_for_response(&r429, 0),
        Duration::from_millis(1000)
    );
    let r503_bad: HttpResponse =
        HttpResponse::from_bytes(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: soon\r\n\r\n");
    assert_eq!(
        retry_delay_for_response(&r503_bad, 0),
        retry_backoff_duration(0)
    );
    let r502: HttpResponse = HttpResponse::from_bytes(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
    assert_eq!(
        retry_delay_for_response(&r502, 1),
        retry_backoff_duration(1)
    );
}

#[tokio::test]
async fn test_h2_protocol_methods_headers_uris_redirects_chunks_and_errors() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            spawn(async move {
                let Ok(mut conn) = h2::server::handshake(tcp).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path: String = req.uri().path().to_owned();
                    let method_str: String = req.method().as_str().to_owned();
                    if path == "/rst-body" {
                        respond.send_reset(h2::Reason::CANCEL);
                        continue;
                    }
                    if path == "/rst-resp" {
                        let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _: Result<(), h2::Error> =
                                send.send_data(Bytes::from_static(b"part"), false);
                            send.send_reset(h2::Reason::CANCEL);
                        }
                        continue;
                    }
                    if path == "/empty" {
                        let resp: Response<()> = Response::builder().status(299).body(()).unwrap();
                        drop(respond.send_response(resp, true));
                        continue;
                    }
                    if path == "/redirect" {
                        let mut resp: Response<()> =
                            Response::builder().status(302).body(()).unwrap();
                        let hdrs: &mut HeaderMap = resp.headers_mut();
                        hdrs.append(
                            HeaderName::from_static("location"),
                            HeaderValue::from_static("/dest"),
                        );
                        hdrs.append(
                            HeaderName::from_static("location"),
                            HeaderValue::from_static("/ignored-second"),
                        );
                        hdrs.append(
                            HeaderName::from_static("set-cookie"),
                            HeaderValue::from_static("a=1"),
                        );
                        hdrs.append(
                            HeaderName::from_static("set-cookie"),
                            HeaderValue::from_static("b=2"),
                        );
                        hdrs.append(
                            HeaderName::from_static("x-raw"),
                            HeaderValue::from_bytes(b"\xff").unwrap(),
                        );
                        drop(respond.send_response(resp, true));
                        continue;
                    }
                    if path == "/multi" {
                        let resp: Response<()> = Response::builder().status(404).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _: Result<(), h2::Error> =
                                send.send_data(Bytes::from_static(b"hello-"), false);
                            let _: Result<(), h2::Error> =
                                send.send_data(Bytes::from_static(b"world"), true);
                        }
                        continue;
                    }
                    let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                    if method_str == "HEAD" {
                        drop(respond.send_response(resp, true));
                    } else if let Ok(mut send) = respond.send_response(resp, false) {
                        let _: Result<(), h2::Error> =
                            send.send_data(Bytes::from(method_str), true);
                    }
                }
            });
        }
    });
    for method in [
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Trace,
    ] {
        let mut req: HttpRequest = RequestBuilder::new()
            .method(method.clone())
            .url(format!("http://{addr}/method"))
            .http2_only()
            .keep_alive(true)
            .header("Host", "ignored.test")
            .header("Connection", "keep-alive")
            .header("Keep-Alive", "timeout=5")
            .header("Transfer-Encoding", "chunked")
            .header("Upgrade", "h2c")
            .header("Accept", "text/plain")
            .header("User-Agent", "h2-agent")
            .header("X-Custom", "v")
            .timeout(3000)
            .build();
        let resp: HttpResponse = req.send_async().await.unwrap();
        assert_eq!(resp.get_status_code(), 200);
        if method == Method::Head {
            assert!(resp.bytes().is_empty());
        } else {
            assert_eq!(resp.text(), method.to_string());
        }
    }
    let long_path: String = format!("/{}", "a".repeat(300));
    let long_resp: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}{long_path}?q=1"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(long_resp.get_status_code(), 200);
    let long_no_q: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}{long_path}"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(long_no_q.get_status_code(), 200);
    let empty_resp: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}/empty"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(empty_resp.get_status_code(), 299);
    assert!(empty_resp.get_headers().is_empty());
    let redir_resp: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}/redirect"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(redir_resp.get_status_code(), 302);
    assert_eq!(redir_resp.location(), Some("/ignored-second"));
    assert_eq!(redir_resp.set_cookies(), vec!["a=1", "b=2"]);
    assert_eq!(redir_resp.get_header("x-raw"), Some("\u{fffd}"));
    let redir_followed: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}/redirect"))
        .http2_only()
        .redirect()
        .max_redirect_times(2)
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(redir_followed.get_status_code(), 200);
    assert_eq!(redir_followed.text(), "GET");
    let multi_resp: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}/multi"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(multi_resp.get_status_code(), 404);
    assert_eq!(multi_resp.get_reason_phrase(), "Not Found");
    assert_eq!(multi_resp.bytes(), b"hello-world");
    let rst_post: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .post(format!("http://{addr}/rst-body"))
        .http2_only()
        .keep_alive(true)
        .body(vec![b'X'; 131_072])
        .timeout(3000)
        .send_async()
        .await;
    assert!(rst_post.is_err());
    let rst_resp: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .post(format!("http://{addr}/rst-resp"))
        .http2_only()
        .keep_alive(false)
        .timeout(3000)
        .send_async()
        .await;
    assert!(rst_resp.is_err());
    server.abort();
    let redial_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redial_addr: SocketAddr = redial_listener.local_addr().unwrap();
    let redial_srv: JoinHandle<()> = spawn(async move {
        for conn_idx in 0..3usize {
            let Ok((tcp, _)) = redial_listener.accept().await else {
                break;
            };
            spawn(async move {
                let Ok(mut conn) = h2::server::handshake(tcp).await else {
                    return;
                };
                let mut stream_idx: usize = 0;
                while let Some(Ok((_, mut respond))) = conn.accept().await {
                    stream_idx += 1;
                    if conn_idx == 0 && stream_idx == 2 {
                        respond.send_reset(h2::Reason::INTERNAL_ERROR);
                        break;
                    }
                    let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _: Result<(), h2::Error> =
                            send.send_data(Bytes::from(format!("c{conn_idx}-s{stream_idx}")), true);
                    }
                    if conn_idx == 1 {
                        conn.graceful_shutdown();
                        let _: Result<(), h2::Error> =
                            poll_fn(|cx: &mut Context<'_>| conn.poll_closed(cx)).await;
                        break;
                    }
                }
            });
        }
    });
    let r1: HttpResponse = RequestBuilder::new()
        .get(format!("http://{redial_addr}/1"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r1.text(), "c0-s1");
    let r2: HttpResponse = RequestBuilder::new()
        .get(format!("http://{redial_addr}/2"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r2.text(), "c1-s1");
    sleep(Duration::from_millis(40)).await;
    let r3: HttpResponse = RequestBuilder::new()
        .get(format!("http://{redial_addr}/3"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r3.text(), "c2-s1");
    redial_srv.abort();
    let bad_h2_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_h2_addr: SocketAddr = bad_h2_listener.local_addr().unwrap();
    let bad_h2_srv: JoinHandle<()> = spawn(async move {
        if let Ok((mut tcp, _)) = bad_h2_listener.accept().await {
            let _: Result<(), io::Error> = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _: Result<(), io::Error> = tcp.shutdown().await;
        }
    });
    assert!(
        RequestBuilder::new()
            .get(format!("http://{bad_h2_addr}/"))
            .http2_only()
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    bad_h2_srv.await.unwrap();
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_addr: SocketAddr = v6_listener.local_addr().unwrap();
        let v6_port: u16 = v6_addr.port();
        let v6_srv: JoinHandle<()> = spawn(async move {
            let Ok((tcp, _)) = v6_listener.accept().await else {
                return;
            };
            let Ok(mut conn) = h2::server::handshake(tcp).await else {
                return;
            };
            while let Some(Ok((_, mut respond))) = conn.accept().await {
                let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                if let Ok(mut send) = respond.send_response(resp, false) {
                    let _: Result<(), h2::Error> = send.send_data(Bytes::from_static(b"v6"), true);
                }
            }
        });
        let v6_short: HttpResponse = RequestBuilder::new()
            .get(format!("http://[::1]:{v6_port}/v6"))
            .http2_only()
            .keep_alive(true)
            .timeout(3000)
            .send_async()
            .await
            .unwrap();
        assert_eq!(v6_short.text(), "v6");
        let v6_long: HttpResponse = RequestBuilder::new()
            .get(format!("http://[::1]:{v6_port}{long_path}?a=1"))
            .http2_only()
            .keep_alive(true)
            .timeout(3000)
            .send_async()
            .await
            .unwrap();
        assert_eq!(v6_long.text(), "v6");
        v6_srv.abort();
    }
}

#[tokio::test]
async fn test_https_proxy_and_tls_h2_over_http_and_socks5_proxies() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let acceptor_h1: TlsAcceptor = build_test_tls_acceptor(vec![b"http/1.1".to_vec()]);
    let acceptor_h2: TlsAcceptor = build_test_tls_acceptor(vec![b"h2".to_vec()]);
    let https_proxy_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_proxy_port: u16 = https_proxy_listener.local_addr().unwrap().port();
    let https_proxy_acc: TlsAcceptor = acceptor_h1.clone();
    let https_proxy_srv: JoinHandle<()> = spawn(async move {
        for _ in 0..2usize {
            let Ok((tcp, _)) = https_proxy_listener.accept().await else {
                break;
            };
            let acc: TlsAcceptor = https_proxy_acc.clone();
            spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf: [u8; 512] = [0u8; 512];
                let _: usize = tls.read(&mut buf).await.unwrap_or(0);
                let _: Result<(), io::Error> = tls
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _: usize = tls.read(&mut buf).await.unwrap_or(0);
                let _: Result<(), io::Error> = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhttps-prx")
                    .await;
                let _: Result<(), io::Error> = tls.shutdown().await;
            });
        }
    });
    let r_hp_async: HttpResponse = RequestBuilder::new()
        .get("http://example.test:80/")
        .proxy(Proxy::https("127.0.0.1", https_proxy_port))
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_hp_async.text(), "https-prx");
    let r_hp_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("http://example.test:80/")
            .proxy(Proxy::https("127.0.0.1", https_proxy_port))
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_hp_sync.text(), "https-prx");
    https_proxy_srv.await.unwrap();
    let http_tls_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_tls_port: u16 = http_tls_listener.local_addr().unwrap().port();
    let http_tls_case: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let http_tls_case_srv: Arc<AtomicUsize> = Arc::clone(&http_tls_case);
    let acc1_a: TlsAcceptor = acceptor_h1.clone();
    let acc2_a: TlsAcceptor = acceptor_h2.clone();
    let http_tls_srv: JoinHandle<()> = spawn(async move {
        for _ in 0..4usize {
            let Ok((mut tcp, _)) = http_tls_listener.accept().await else {
                break;
            };
            let idx: usize = http_tls_case_srv.fetch_add(1, Ordering::SeqCst);
            let acc: TlsAcceptor = if idx == 2 {
                acc2_a.clone()
            } else {
                acc1_a.clone()
            };
            spawn(async move {
                let mut buf: [u8; 512] = [0u8; 512];
                let _: usize = tcp.read(&mut buf).await.unwrap_or(0);
                let _: Result<(), io::Error> = tcp
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                if idx == 2 {
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    if let Some(Ok((_, mut respond))) = conn.accept().await {
                        let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _: Result<(), h2::Error> =
                                send.send_data(Bytes::from_static(b"h2-prx"), true);
                        }
                        conn.graceful_shutdown();
                        let _: Result<(), h2::Error> =
                            poll_fn(|cx: &mut Context<'_>| conn.poll_closed(cx)).await;
                    }
                } else {
                    let _: usize = tls.read(&mut buf).await.unwrap_or(0);
                    let _: Result<(), io::Error> = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntls-h1")
                        .await;
                    let _: Result<(), io::Error> = tls.shutdown().await;
                }
            });
        }
    });
    let r_ht_async: HttpResponse = RequestBuilder::new()
        .get("https://127.0.0.1:443/")
        .proxy(Proxy::http("127.0.0.1", http_tls_port))
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_ht_async.text(), "tls-h1");
    let r_ht_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("https://127.0.0.1:443/")
            .proxy(Proxy::http("127.0.0.1", http_tls_port))
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_ht_sync.text(), "tls-h1");
    let r_ht_h2: HttpResponse = RequestBuilder::new()
        .get("https://127.0.0.1:443/")
        .http2_only()
        .proxy(Proxy::http("127.0.0.1", http_tls_port))
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_ht_h2.text(), "h2-prx");
    assert!(
        RequestBuilder::new()
            .get("https://127.0.0.1:443/")
            .http2_only()
            .proxy(Proxy::http("127.0.0.1", http_tls_port))
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(3000)
            .send_async()
            .await
            .is_err()
    );
    http_tls_srv.abort();
    let socks_tls_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_tls_port: u16 = socks_tls_listener.local_addr().unwrap().port();
    let socks_tls_case: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let socks_tls_case_srv: Arc<AtomicUsize> = Arc::clone(&socks_tls_case);
    let acc1_b: TlsAcceptor = acceptor_h1.clone();
    let acc2_b: TlsAcceptor = acceptor_h2.clone();
    let socks_tls_srv: JoinHandle<()> = spawn(async move {
        for _ in 0..4usize {
            let Ok((mut tcp, _)) = socks_tls_listener.accept().await else {
                break;
            };
            let idx: usize = socks_tls_case_srv.fetch_add(1, Ordering::SeqCst);
            let acc: TlsAcceptor = if idx == 2 {
                acc2_b.clone()
            } else {
                acc1_b.clone()
            };
            spawn(async move {
                let mut g: [u8; 3] = [0u8; 3];
                let _: usize = tcp.read_exact(&mut g).await.unwrap();
                let _: Result<(), io::Error> = tcp.write_all(&[0x05, 0x00]).await;
                let mut c: [u8; 10] = [0u8; 10];
                let _: usize = tcp.read_exact(&mut c).await.unwrap();
                let _: Result<(), io::Error> = tcp
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 1, 187])
                    .await;
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                if idx == 2 {
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    if let Some(Ok((_, mut respond))) = conn.accept().await {
                        let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _: Result<(), h2::Error> =
                                send.send_data(Bytes::from_static(b"s5-h2"), true);
                        }
                        conn.graceful_shutdown();
                        let _: Result<(), h2::Error> =
                            poll_fn(|cx: &mut Context<'_>| conn.poll_closed(cx)).await;
                    }
                } else {
                    let mut buf: [u8; 512] = [0u8; 512];
                    let _: usize = tls.read(&mut buf).await.unwrap_or(0);
                    let _: Result<(), io::Error> = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ns5-h1")
                        .await;
                    let _: Result<(), io::Error> = tls.shutdown().await;
                }
            });
        }
    });
    let r_s5_async: HttpResponse = RequestBuilder::new()
        .get("https://127.0.0.1:443/")
        .proxy(Proxy::socks5("127.0.0.1", socks_tls_port))
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_s5_async.text(), "s5-h1");
    let r_s5_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("https://127.0.0.1:443/")
            .proxy(Proxy::socks5("127.0.0.1", socks_tls_port))
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_s5_sync.text(), "s5-h1");
    let r_s5_h2: HttpResponse = RequestBuilder::new()
        .get("https://127.0.0.1:443/")
        .http2_only()
        .proxy(Proxy::socks5("127.0.0.1", socks_tls_port))
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_s5_h2.text(), "s5-h2");
    assert!(
        RequestBuilder::new()
            .get("https://127.0.0.1:443/")
            .http2_only()
            .proxy(Proxy::socks5("127.0.0.1", socks_tls_port))
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(3000)
            .send_async()
            .await
            .is_err()
    );
    socks_tls_srv.abort();
    let direct_h1_tls_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_h1_tls_port: u16 = direct_h1_tls_listener.local_addr().unwrap().port();
    let acc1_c: TlsAcceptor = acceptor_h1.clone();
    let direct_h1_tls_srv: JoinHandle<()> = spawn(async move {
        for _ in 0..3usize {
            let Ok((tcp, _)) = direct_h1_tls_listener.accept().await else {
                break;
            };
            let acc: TlsAcceptor = acc1_c.clone();
            spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf: [u8; 512] = [0u8; 512];
                let _: usize = tls.read(&mut buf).await.unwrap_or(0);
                let _: Result<(), io::Error> = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nsync")
                    .await;
                let _: Result<(), io::Error> = tls.shutdown().await;
            });
        }
    });
    assert!(
        RequestBuilder::new()
            .get(format!("https://127.0.0.1:{direct_h1_tls_port}/"))
            .http2_only()
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    let sync_tls_ok: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("https://127.0.0.1:{direct_h1_tls_port}/"))
            .root_cert_pem(TEST_CA_PEM)
            .unwrap()
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_tls_ok.text(), "sync");
    let sync_tls_untrusted: Result<HttpResponse, RequestError> =
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("https://127.0.0.1:{direct_h1_tls_port}/"))
                .timeout(2000)
                .send()
        })
        .await
        .unwrap();
    assert!(sync_tls_untrusted.is_err());
    direct_h1_tls_srv.abort();
}

#[tokio::test]
async fn test_http_request_redirects_retries_timeouts_methods_and_streaming() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    assert_eq!(
        HttpRequest::get("http://example.test/plain")
            .full_path()
            .unwrap(),
        "/plain"
    );
    let mut bad_empty_method: HttpRequest = RequestBuilder::new()
        .method(Method::Unknown(String::new()))
        .url("http://127.0.0.1:9/")
        .build();
    assert!(bad_empty_method.send_async().await.is_err());
    for bad_ver_str in ["NOPE/1.1", "HTTP/"] {
        let mut req_v: HttpRequest = HttpRequest::get("http://127.0.0.1:9/");
        req_v
            .get_mut_config()
            .set_http_version(HttpVersion::Unknown(bad_ver_str.to_owned()));
        assert!(req_v.send().is_err());
    }
    let bad_sni: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .get("https://bad_host_name:443/")
        .proxy(Proxy::http("127.0.0.1", 9))
        .timeout(1000)
        .send_async()
        .await;
    assert!(bad_sni.is_err());
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let port: u16 = addr.port();
    let retry_hits: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let retry_hits_srv: Arc<AtomicUsize> = Arc::clone(&retry_hits);
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let retry_counter: Arc<AtomicUsize> = Arc::clone(&retry_hits_srv);
            spawn(async move {
                let mut req_buf: Vec<u8> = Vec::new();
                let mut tmp: [u8; 1024] = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if find_double_crlf(&req_buf, 0).is_some() {
                        break;
                    }
                }
                let req_str: String = String::from_utf8_lossy(&req_buf).into_owned();
                let first_line: &str = req_str.lines().next().unwrap_or_default();
                let path: &str = first_line.split_whitespace().nth(1).unwrap_or("/");
                match path {
                    "/r-chain-1" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /r-chain-2?k=1\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/r-chain-2?k=1" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: ?k=2\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/r-chain-2?k=2" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: sub/leaf?k=3\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/sub/leaf?k=3" => {
                        let loc: String = format!(
                            "HTTP/1.1 302 Found\r\nLocation: //127.0.0.1:{port}/r-dot/\r\nContent-Length: 0\r\n\r\n"
                        );
                        let _: Result<(), io::Error> = stream.write_all(loc.as_bytes()).await;
                    }
                    "/r-dot/" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /a/.\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/a/" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /b/c/..\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/b/" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: ./final\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/b/final" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nchain")
                            .await;
                    }
                    "/r-empty-loc" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: #onlyfrag\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/r-nonutf8-loc" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /\xff\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/r-303" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 303 See Other\r\nLocation: /echo-method\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/r-307" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo-method\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/r-same-origin" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /echo-auth\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/echo-auth" => {
                        let has_auth: &[u8] = if req_str
                            .to_ascii_lowercase()
                            .contains("authorization: bearer keep")
                        {
                            b"yes"
                        } else {
                            b"no!"
                        };
                        let mut out: Vec<u8> =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n".to_vec();
                        out.extend_from_slice(has_auth);
                        let _: Result<(), io::Error> = stream.write_all(&out).await;
                    }
                    "/echo-method" => {
                        let method_word: &str = first_line.split_whitespace().next().unwrap_or("");
                        let resp: String = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{method_word}",
                            method_word.len()
                        );
                        let _: Result<(), io::Error> = stream.write_all(resp.as_bytes()).await;
                    }
                    "/retry-status" => {
                        let n: usize = retry_counter.fetch_add(1, Ordering::SeqCst);
                        let wire: &[u8] = if n == 0 {
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        };
                        let _: Result<(), io::Error> = stream.write_all(wire).await;
                    }
                    "/retry-eof" => {
                        let n: usize = retry_counter.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            let _: Result<(), io::Error> = stream.shutdown().await;
                        } else {
                            let _: Result<(), io::Error> = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await;
                        }
                    }
                    "/slow-big" => {
                        let body: Vec<u8> = vec![b'B'; 20_000];
                        let head: String =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        let _: Result<(), io::Error> = stream.write_all(head.as_bytes()).await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(&body[..10_000]).await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(&body[10_000..]).await;
                    }
                    "/slow-chunked" => {
                        let _: Result<(), io::Error> =
                            stream.write_all(b"HTTP/1.1 100 Continue\r\n").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream
                            .write_all(b"\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"3\r\nabc\r\n").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"0\r\n\r\n").await;
                    }
                    "/slow-close" => {
                        let _: Result<(), io::Error> =
                            stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"part1").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"part2").await;
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    "/slow-bad-chunked" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"ZZZ\r\n").await;
                    }
                    "/slow-trunc-chunked" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
                            )
                            .await;
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    "/eof-before-head" => {
                        let _: Result<(), io::Error> =
                            stream.write_all(b"HTTP/1.1 200 OK\r\n").await;
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    "/eof-immediate" => {
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    "/trailing-fixed" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nokEXTRA")
                            .await;
                    }
                    "/gzip-body" => {
                        let gz: Vec<u8> = Compress::Gzip.encode(b"decoded!", 4096).into_owned();
                        let head: String = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                            gz.len()
                        );
                        let _: Result<(), io::Error> = stream.write_all(head.as_bytes()).await;
                        let _: Result<(), io::Error> = stream.write_all(&gz).await;
                    }
                    "/slow-bad-head" => {
                        let _: Result<(), io::Error> = stream.write_all(b"BAD").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b" HEAD\r\n\r\n").await;
                    }
                    _ => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                }
            });
        }
    });
    for method in [
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Options,
        Method::Connect,
        Method::Trace,
        Method::Unknown("PROPFIND".to_owned()),
    ] {
        let resp: HttpResponse = RequestBuilder::new()
            .method(method.clone())
            .url(format!("http://127.0.0.1:{port}/echo-method"))
            .timeout(2000)
            .send_async()
            .await
            .unwrap();
        assert_eq!(resp.text(), method.to_string());
    }
    let sync_chain_ok: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://LOCALHOST:{port}/r-chain-1"))
            .redirect()
            .max_redirect_times(8)
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(sync_chain_ok.get_status_code() == 200 || sync_chain_ok.get_status_code() == 302);
    let max_exceeded_async: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/r-chain-1"))
        .redirect()
        .max_redirect_times(1)
        .timeout(2000)
        .send_async()
        .await;
    assert!(max_exceeded_async.is_err());
    let async_chain: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .get(format!("http://LOCALHOST:{port}/r-chain-1"))
        .redirect()
        .max_redirect_times(6)
        .timeout(3000)
        .send_async()
        .await;
    assert!(async_chain.is_err());
    assert!(
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/r-empty-loc"))
            .redirect()
            .max_redirect_times(2)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/r-nonutf8-loc"))
            .redirect()
            .max_redirect_times(2)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{port}/r-nonutf8-loc"))
                .redirect()
                .max_redirect_times(2)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    let same_auth: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/r-same-origin"))
        .bearer_auth("keep")
        .redirect()
        .max_redirect_times(2)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(same_auth.text(), "yes");
    let r303_put: HttpResponse = RequestBuilder::new()
        .put(format!("http://127.0.0.1:{port}/r-303"))
        .body_text("body")
        .redirect()
        .max_redirect_times(2)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r303_put.text(), "GET");
    let r303_get: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/r-303"))
        .redirect()
        .max_redirect_times(2)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r303_get.text(), "GET");
    let r303_head: HttpResponse = RequestBuilder::new()
        .head(format!("http://127.0.0.1:{port}/r-303"))
        .redirect()
        .max_redirect_times(2)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r303_head.get_status_code(), 200);
    let r307_post: HttpResponse = RequestBuilder::new()
        .post(format!("http://127.0.0.1:{port}/r-307"))
        .body_text("keep")
        .redirect()
        .max_redirect_times(2)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r307_post.text(), "POST");
    retry_hits.store(0, Ordering::SeqCst);
    let sync_retry_503: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/retry-status"))
            .retry(2)
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_retry_503.text(), "ok");
    retry_hits.store(0, Ordering::SeqCst);
    let sync_retry_eof: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/retry-eof"))
            .retry(2)
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_retry_eof.text(), "ok");
    retry_hits.store(0, Ordering::SeqCst);
    let async_retry_eof: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/retry-eof"))
        .retry(2)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(async_retry_eof.text(), "ok");
    let no_timeout_async: HttpResponse = RequestBuilder::new()
        .get(format!("http://localhost:{port}/gzip-body"))
        .decode()
        .send_async()
        .await
        .unwrap();
    assert_eq!(no_timeout_async.text(), "decoded!");
    let no_timeout_ip_async: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/ok"))
        .send_async()
        .await
        .unwrap();
    assert_eq!(no_timeout_ip_async.text(), "ok");
    let sync_misc: (String, String, String) = http_type::tokio::task::spawn_blocking(move || {
        let r_no_to_ip: HttpResponse = RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/ok"))
            .send()
            .unwrap();
        let r_no_to_host: HttpResponse = RequestBuilder::new()
            .get(format!("http://localhost:{port}/gzip-body"))
            .decode()
            .send()
            .unwrap();
        let r_conn_to_host: HttpResponse = RequestBuilder::new()
            .get(format!("http://localhost:{port}/ok"))
            .connect_timeout(1500)
            .timeout(2000)
            .send()
            .unwrap();
        (
            r_no_to_ip.text(),
            r_no_to_host.text(),
            r_conn_to_host.text(),
        )
    })
    .await
    .unwrap();
    assert_eq!(
        sync_misc,
        ("ok".to_owned(), "decoded!".to_owned(), "ok".to_owned())
    );
    let async_big: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/slow-big"))
        .buffer_size(2048)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(async_big.bytes().len(), 20_000);
    let async_huge_buf: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/slow-big"))
        .buffer_size(65_536)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(async_huge_buf.bytes().len(), 20_000);
    let sync_big: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/slow-big"))
            .buffer_size(2048)
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_big.bytes().len(), 20_000);
    let async_chunked: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/slow-chunked"))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(async_chunked.text(), "abc");
    let sync_chunked: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/slow-chunked"))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_chunked.text(), "abc");
    let async_close: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/slow-close"))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(async_close.text(), "part1part2");
    let sync_close: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/slow-close"))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_close.text(), "part1part2");
    let trailing_async: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{port}/trailing-fixed"))
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(trailing_async.text(), "ok");
    let trailing_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{port}/trailing-fixed"))
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(trailing_sync.text(), "ok");
    for err_path in [
        "/slow-bad-chunked",
        "/slow-trunc-chunked",
        "/eof-before-head",
        "/eof-immediate",
        "/slow-bad-head",
    ] {
        assert!(
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{port}{err_path}"))
                .timeout(2000)
                .send_async()
                .await
                .is_err(),
            "async {err_path}"
        );
        let p_owned: String = format!("http://127.0.0.1:{port}{err_path}");
        assert!(
            http_type::tokio::task::spawn_blocking(move || {
                RequestBuilder::new().get(p_owned).timeout(2000).send()
            })
            .await
            .unwrap()
            .is_err(),
            "sync {err_path}"
        );
    }
    let closed_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port: u16 = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    assert!(
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://localhost:{closed_port}/"))
                .connect_timeout(500)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        RequestBuilder::new()
            .get(format!("http://localhost:{closed_port}/"))
            .connect_timeout(500)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        RequestBuilder::new()
            .get(format!("http://localhost:{closed_port}/"))
            .send_async()
            .await
            .is_err()
    );
    assert!(
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://localhost:{closed_port}/"))
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    let h2_slow_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_slow_addr: SocketAddr = h2_slow_listener.local_addr().unwrap();
    let h2_slow_srv: JoinHandle<()> = spawn(async move {
        let Ok((_tcp, _)) = h2_slow_listener.accept().await else {
            return;
        };
        sleep(Duration::from_secs(2)).await;
    });
    assert!(matches!(
        RequestBuilder::new()
            .get(format!("http://{h2_slow_addr}/"))
            .http2_only()
            .timeout(80)
            .send_async()
            .await,
        Err(RequestError::ReadTimeout(_))
    ));
    h2_slow_srv.abort();
    let h2_noto_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_noto_addr: SocketAddr = h2_noto_listener.local_addr().unwrap();
    let h2_noto_srv: JoinHandle<()> = spawn(async move {
        let Ok((tcp, _)) = h2_noto_listener.accept().await else {
            return;
        };
        let Ok(mut conn) = h2::server::handshake(tcp).await else {
            return;
        };
        if let Some(Ok((_, mut respond))) = conn.accept().await {
            let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(resp, false) {
                let _: Result<(), h2::Error> = send.send_data(Bytes::from_static(b"noto"), true);
            }
            conn.graceful_shutdown();
            let _: Result<(), h2::Error> =
                poll_fn(|cx: &mut Context<'_>| conn.poll_closed(cx)).await;
        }
    });
    let h2_noto_resp: HttpResponse = RequestBuilder::new()
        .get(format!("http://{h2_noto_addr}/"))
        .http2_only()
        .send_async()
        .await
        .unwrap();
    assert_eq!(h2_noto_resp.text(), "noto");
    h2_noto_srv.abort();
    server.abort();
}

#[tokio::test]
async fn test_h2_direct_uri_validation_and_body_cap() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            spawn(async move {
                let Ok(mut conn) = h2::server::handshake(tcp).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path: String = req.uri().path().to_owned();
                    spawn(async move {
                        if path == "/oversized" {
                            let resp: Response<()> =
                                Response::builder().status(200).body(()).unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                static BLOCK: [u8; 65_536] = [0u8; 65_536];
                                for idx in 0..1025usize {
                                    send.reserve_capacity(BLOCK.len());
                                    let granted: Option<Result<usize, h2::Error>> =
                                        poll_fn(|cx: &mut Context<'_>| send.poll_capacity(cx))
                                            .await;
                                    if !matches!(granted, Some(Ok(cap)) if cap > 0) {
                                        break;
                                    }
                                    if send
                                        .send_data(Bytes::from_static(&BLOCK), idx == 1024)
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            return;
                        }
                        let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _: Result<(), h2::Error> =
                                send.send_data(Bytes::from_static(b"ok"), true);
                        }
                    });
                }
            });
        }
    });
    let oversized_res: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .get(format!("http://{addr}/oversized"))
        .http2_only()
        .keep_alive(false)
        .timeout(5000)
        .send_async()
        .await;
    assert!(matches!(
        oversized_res,
        Err(RequestError::ContentLengthTooLarge(_))
    ));
    let client_tcp: net::TcpStream = net::TcpStream::connect(addr).await.unwrap();
    let (sender, conn): (SendRequest<Bytes>, _) =
        Builder::new().handshake(client_tcp).await.unwrap();
    let conn_task: JoinHandle<()> = spawn(async move {
        let _: Result<(), h2::Error> = conn.await;
    });
    let lookup_v6_short: PoolLookup<'_> = PoolLookup {
        is_https: false,
        host: "::1",
        port: addr.port(),
        proxy: None,
        root_fp: 910_001,
        sync_timeout_ms: 0,
    };
    put_h2_sender(lookup_v6_short, sender.clone());
    let base_req: HttpRequest = RequestBuilder::new()
        .get("http://127.0.0.1/")
        .http2_only()
        .keep_alive(true)
        .build();
    let v6_empty_path: (HttpResponse, Option<Vec<u8>>) = send_h2_exchange_async(
        &base_req,
        H2ExchangeTarget {
            url: FastUrlParts {
                is_https: false,
                host: "::1",
                port: addr.port(),
                path: "",
                query: "",
            },
            method_token: "GET",
            is_head: false,
            lookup: lookup_v6_short,
        },
    )
    .await
    .unwrap();
    assert_eq!(v6_empty_path.0.text(), "ok");
    let long_path: String = format!("/{}", "p".repeat(280));
    let v6_long_path: (HttpResponse, Option<Vec<u8>>) = send_h2_exchange_async(
        &base_req,
        H2ExchangeTarget {
            url: FastUrlParts {
                is_https: false,
                host: "::1",
                port: addr.port(),
                path: long_path.as_str(),
                query: "",
            },
            method_token: "GET",
            is_head: false,
            lookup: lookup_v6_short,
        },
    )
    .await
    .unwrap();
    assert_eq!(v6_long_path.0.text(), "ok");
    let def_http_ok: (HttpResponse, Option<Vec<u8>>) = send_h2_exchange_async(
        &base_req,
        H2ExchangeTarget {
            url: FastUrlParts {
                is_https: false,
                host: "example.test",
                port: 80,
                path: "/ok",
                query: "",
            },
            method_token: "GET",
            is_head: false,
            lookup: lookup_v6_short,
        },
    )
    .await
    .unwrap();
    assert_eq!(def_http_ok.0.text(), "ok");
    let def_https_long: (HttpResponse, Option<Vec<u8>>) = send_h2_exchange_async(
        &base_req,
        H2ExchangeTarget {
            url: FastUrlParts {
                is_https: true,
                host: "example.test",
                port: 443,
                path: long_path.as_str(),
                query: "k=v",
            },
            method_token: "GET",
            is_head: false,
            lookup: lookup_v6_short,
        },
    )
    .await
    .unwrap();
    assert_eq!(def_https_long.0.text(), "ok");
    let bad_uri_short: Result<(HttpResponse, Option<Vec<u8>>), RequestError> =
        send_h2_exchange_async(
            &base_req,
            H2ExchangeTarget {
                url: FastUrlParts {
                    is_https: false,
                    host: "bad host",
                    port: 80,
                    path: "/",
                    query: "",
                },
                method_token: "GET",
                is_head: false,
                lookup: lookup_v6_short,
            },
        )
        .await;
    assert!(matches!(bad_uri_short, Err(RequestError::InvalidUrl(_))));
    let bad_uri_long: Result<(HttpResponse, Option<Vec<u8>>), RequestError> =
        send_h2_exchange_async(
            &base_req,
            H2ExchangeTarget {
                url: FastUrlParts {
                    is_https: false,
                    host: "bad host",
                    port: 80,
                    path: long_path.as_str(),
                    query: "",
                },
                method_token: "GET",
                is_head: false,
                lookup: lookup_v6_short,
            },
        )
        .await;
    assert!(matches!(bad_uri_long, Err(RequestError::InvalidUrl(_))));
    let bad_method: Result<(HttpResponse, Option<Vec<u8>>), RequestError> = send_h2_exchange_async(
        &base_req,
        H2ExchangeTarget {
            url: FastUrlParts {
                is_https: false,
                host: "example.test",
                port: 80,
                path: "/",
                query: "",
            },
            method_token: "BAD METHOD",
            is_head: false,
            lookup: lookup_v6_short,
        },
    )
    .await;
    assert!(bad_method.is_err());
    let mut bad_name_req: HttpRequest = base_req.clone();
    bad_name_req.set_header("Bad Name", "val");
    assert!(
        send_h2_exchange_async(
            &bad_name_req,
            H2ExchangeTarget {
                url: FastUrlParts {
                    is_https: false,
                    host: "example.test",
                    port: 80,
                    path: "/",
                    query: "",
                },
                method_token: "GET",
                is_head: false,
                lookup: lookup_v6_short,
            },
        )
        .await
        .is_err()
    );
    let mut bad_val_req: HttpRequest = base_req.clone();
    bad_val_req.set_header("x-ok", "bad\r\nval");
    assert!(
        send_h2_exchange_async(
            &bad_val_req,
            H2ExchangeTarget {
                url: FastUrlParts {
                    is_https: false,
                    host: "example.test",
                    port: 80,
                    path: "/",
                    query: "",
                },
                method_token: "GET",
                is_head: false,
                lookup: lookup_v6_short,
            },
        )
        .await
        .is_err()
    );
    remove_h2_sender(lookup_v6_short);
    conn_task.abort();
    server.abort();
}

#[tokio::test]
async fn test_http_request_sync_async_redials_writes_redirects_and_framing() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let proxy_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port: u16 = proxy_listener.local_addr().unwrap().port();
    let proxy_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = proxy_listener.accept().await else {
                break;
            };
            spawn(async move {
                let mut buf: [u8; 2048] = [0u8; 2048];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let head: String = String::from_utf8_lossy(&buf[..n]).into_owned();
                if head.starts_with("CONNECT ") {
                    let _: Result<(), io::Error> = stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let Ok(rn) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req_line: String = String::from_utf8_lossy(&buf[..rn])
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let resp: &[u8] = if req_line.starts_with("GET /a ") {
                        b"HTTP/1.1 302 Found\r\nLocation: /dir/\r\nContent-Length: 0\r\n\r\n"
                    } else if req_line.starts_with("GET /dir/ ") {
                        b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nroot"
                    };
                    let _: Result<(), io::Error> = stream.write_all(resp).await;
                }
            });
        }
    });
    assert!(
        RequestBuilder::new()
            .get("https://bad_host_name:443/")
            .proxy(Proxy::http("127.0.0.1", proxy_port))
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get("https://bad_host_name:443/")
                .proxy(Proxy::http("127.0.0.1", proxy_port))
                .keep_alive(false)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    let no_port_redir: HttpResponse = RequestBuilder::new()
        .get("http://example.test/a")
        .proxy(Proxy::http("127.0.0.1", proxy_port))
        .redirect()
        .max_redirect_times(4)
        .keep_alive(false)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(no_port_redir.text(), "root");
    proxy_srv.abort();
    let http_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port: u16 = http_listener.local_addr().unwrap().port();
    let http_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            spawn(async move {
                let mut buf: [u8; 4096] = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let text: String = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path: String = text
                    .lines()
                    .next()
                    .and_then(|l: &str| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                match path.as_str() {
                    "/downgrade-dest" => {
                        let has_auth: bool = text.to_ascii_lowercase().contains("authorization:");
                        let body: &[u8] = if has_auth { b"leaked" } else { b"clean" };
                        let head: String =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        let _: Result<(), io::Error> = stream.write_all(head.as_bytes()).await;
                        let _: Result<(), io::Error> = stream.write_all(body).await;
                    }
                    "/bad-framing" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                    }
                    "/empty-fast" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    "/interim-fast" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                    "/chunked-fast" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
                            .await;
                    }
                    "/chunked-bad-fast" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\n",
                            )
                            .await;
                    }
                    "/bad-head-fast" => {
                        let _: Result<(), io::Error> = stream.write_all(b"BAD\r\n\r\n").await;
                    }
                    "/chunked-close" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n")
                            .await;
                    }
                    "/chunked-trailing" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nEXTRA")
                            .await;
                    }
                    "/fixed-trunc" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi")
                            .await;
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    "/fixed-split-trailing" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                            .await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"okEXTRA").await;
                    }
                    "/head-3parts" => {
                        let _: Result<(), io::Error> = stream.write_all(b"HTTP/1.1 200").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> =
                            stream.write_all(b" OK\r\nContent-Length: 2").await;
                        sleep(Duration::from_millis(10)).await;
                        let _: Result<(), io::Error> = stream.write_all(b"\r\n\r\nok").await;
                    }
                    "/first-timeout" => {
                        sleep(Duration::from_millis(200)).await;
                    }
                    "/fast-many-bytes" => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500000\r\n\r\n")
                            .await;
                        static BLOCK: [u8; 65_536] = [b'a'; 65_536];
                        for _ in 0..8usize {
                            if stream.write_all(&BLOCK).await.is_err() {
                                break;
                            }
                        }
                    }
                    "/close-oversized" => {
                        let _: Result<(), io::Error> =
                            stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await;
                        static BLOCK: [u8; 65_536] = [0u8; 65_536];
                        for _ in 0..1025usize {
                            if stream.write_all(&BLOCK).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                }
            });
        }
    });
    let tls_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port: u16 = tls_listener.local_addr().unwrap().port();
    let acceptor: TlsAcceptor = build_test_tls_acceptor(vec![b"http/1.1".to_vec()]);
    let tls_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let acc: TlsAcceptor = acceptor.clone();
            spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf: [u8; 1024] = [0u8; 1024];
                if tls.read(&mut buf).await.is_ok() {
                    let resp: String = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{http_port}/downgrade-dest\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _: Result<(), io::Error> = tls.write_all(resp.as_bytes()).await;
                    let _: Result<(), io::Error> = tls.flush().await;
                }
            });
        }
    });
    let downgrade_resp: HttpResponse = RequestBuilder::new()
        .get(format!("https://127.0.0.1:{tls_port}/start"))
        .root_cert_pem(TEST_CA_PEM)
        .unwrap()
        .bearer_auth("secret")
        .redirect()
        .max_redirect_times(2)
        .keep_alive(false)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(downgrade_resp.text(), "clean");
    assert!(
        RequestBuilder::new()
            .get(format!("https://127.0.0.1:{tls_port}/untrusted"))
            .http2_only()
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        RequestBuilder::new()
            .get("http://127.0.0.1:80/")
            .proxy(Proxy::https("127.0.0.1", tls_port))
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    let untrusted_tunnel_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let untrusted_tunnel_port: u16 = untrusted_tunnel_listener.local_addr().unwrap().port();
    let untrusted_tunnel_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut client, _)) = untrusted_tunnel_listener.accept().await else {
                break;
            };
            spawn(async move {
                let mut buf: [u8; 512] = [0u8; 512];
                let Ok(n) = client.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if buf[0] == 0x05 {
                    let _: Result<(), io::Error> = client.write_all(&[0x05, 0x00]).await;
                    let Ok(_) = client.read(&mut buf).await else {
                        return;
                    };
                    let _: Result<(), io::Error> = client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                        .await;
                } else {
                    let _: Result<(), io::Error> = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                }
                if let Ok(mut target) =
                    tokio::net::TcpStream::connect(("127.0.0.1", tls_port)).await
                {
                    let _: Result<(u64, u64), io::Error> =
                        tokio::io::copy_bidirectional(&mut client, &mut target).await;
                }
            });
        }
    });
    assert!(
        RequestBuilder::new()
            .get(format!("https://127.0.0.1:{tls_port}/"))
            .proxy(Proxy::http("127.0.0.1", untrusted_tunnel_port))
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        RequestBuilder::new()
            .get(format!("https://127.0.0.1:{tls_port}/"))
            .proxy(Proxy::socks5("127.0.0.1", untrusted_tunnel_port))
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    untrusted_tunnel_srv.abort();
    tls_srv.abort();
    assert!(
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{http_port}/bad-framing"))
            .retry(2)
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{http_port}/bad-framing"))
                .retry(2)
                .keep_alive(false)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    for ok_path in [
        "/empty-fast",
        "/interim-fast",
        "/chunked-fast",
        "/chunked-close",
        "/chunked-trailing",
        "/fixed-split-trailing",
        "/head-3parts",
    ] {
        let a_resp: HttpResponse = RequestBuilder::new()
            .get(format!("http://127.0.0.1:{http_port}{ok_path}"))
            .keep_alive(true)
            .timeout(2000)
            .send_async()
            .await
            .unwrap();
        assert_eq!(a_resp.get_status_code(), 200);
        let url_s: String = format!("http://127.0.0.1:{http_port}{ok_path}");
        let s_resp: HttpResponse = tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(url_s)
                .keep_alive(true)
                .timeout(2000)
                .send()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(s_resp.get_status_code(), 200);
    }
    let sync_no_timeout_multi: HttpResponse = tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{http_port}/head-3parts"))
            .keep_alive(false)
            .timeout(0)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_no_timeout_multi.text(), "ok");
    assert!(matches!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{http_port}/fast-many-bytes"))
                .buffer_size(1)
                .keep_alive(false)
                .timeout(15)
                .send()
        })
        .await
        .unwrap(),
        Err(RequestError::ReadTimeout(_))
    ));
    for err_path in ["/chunked-bad-fast", "/bad-head-fast", "/fixed-trunc"] {
        assert!(
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{http_port}{err_path}"))
                .keep_alive(false)
                .timeout(2000)
                .send_async()
                .await
                .is_err()
        );
        let url_s: String = format!("http://127.0.0.1:{http_port}{err_path}");
        assert!(
            tokio::task::spawn_blocking(move || {
                RequestBuilder::new()
                    .get(url_s)
                    .keep_alive(false)
                    .timeout(2000)
                    .send()
            })
            .await
            .unwrap()
            .is_err()
        );
    }
    assert!(matches!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{http_port}/first-timeout"))
                .keep_alive(false)
                .timeout(60)
                .send()
        })
        .await
        .unwrap(),
        Err(RequestError::ReadTimeout(_))
    ));
    assert!(matches!(
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{http_port}/close-oversized"))
            .keep_alive(false)
            .timeout(5000)
            .send_async()
            .await,
        Err(RequestError::ContentLengthTooLarge(_))
    ));
    assert!(matches!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{http_port}/close-oversized"))
                .keep_alive(false)
                .timeout(5000)
                .send()
        })
        .await
        .unwrap(),
        Err(RequestError::ContentLengthTooLarge(_))
    ));
    http_srv.abort();
    let rst_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rst_port: u16 = rst_listener.local_addr().unwrap().port();
    let rst_mode: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let rst_mode_srv: Arc<AtomicUsize> = Arc::clone(&rst_mode);
    let rst_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = rst_listener.accept().await else {
                break;
            };
            let mode: usize = rst_mode_srv.load(Ordering::SeqCst);
            spawn(async move {
                let mut one: [u8; 1] = [0u8; 1];
                match mode {
                    0 => {
                        let _: Result<usize, io::Error> = stream.read(&mut one).await;
                    }
                    1 => {
                        let _: Result<usize, io::Error> = stream.read(&mut one).await;
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                            .await;
                        sleep(Duration::from_millis(15)).await;
                    }
                    _ => {}
                }
            });
        }
    });
    let big_body: Vec<u8> = vec![b'B'; 4 * 1024 * 1024];
    rst_mode.store(0, Ordering::SeqCst);
    assert!(
        RequestBuilder::new()
            .post(format!("http://127.0.0.1:{rst_port}/rst1"))
            .body(vec![b'A'; 4096])
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .post(format!("http://127.0.0.1:{rst_port}/rst1"))
                .body(vec![b'A'; 4096])
                .keep_alive(false)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        RequestBuilder::new()
            .post(format!("http://127.0.0.1:{rst_port}/write-err"))
            .body(big_body.clone())
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    let big_body_sync: Vec<u8> = big_body.clone();
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .post(format!("http://127.0.0.1:{rst_port}/write-err"))
                .body(big_body_sync)
                .keep_alive(false)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    rst_mode.store(1, Ordering::SeqCst);
    assert!(
        RequestBuilder::new()
            .post(format!("http://127.0.0.1:{rst_port}/rst-loop"))
            .body(vec![b'A'; 4096])
            .keep_alive(false)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .post(format!("http://127.0.0.1:{rst_port}/rst-loop"))
                .body(vec![b'A'; 4096])
                .keep_alive(false)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    rst_srv.abort();
    let pool_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_port: u16 = pool_listener.local_addr().unwrap().port();
    let second_action: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let second_action_srv: Arc<AtomicUsize> = Arc::clone(&second_action);
    let pool_conn_idx: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let pool_conn_idx_srv: Arc<AtomicUsize> = Arc::clone(&pool_conn_idx);
    let pool_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = pool_listener.accept().await else {
                break;
            };
            let conn_id: usize = pool_conn_idx_srv.fetch_add(1, Ordering::SeqCst);
            let act_ref: Arc<AtomicUsize> = Arc::clone(&second_action_srv);
            spawn(async move {
                let mut buf: [u8; 4096] = [0u8; 4096];
                if conn_id % 2 == 1 {
                    let mut req_bytes: Vec<u8> = Vec::new();
                    let mut expected_total: Option<usize> = None;
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        req_bytes.extend_from_slice(&buf[..n]);
                        if expected_total.is_none()
                            && let Some(end) = find_double_crlf(&req_bytes, 0)
                        {
                            let head_str: String =
                                String::from_utf8_lossy(&req_bytes[..end]).to_ascii_lowercase();
                            let cl: usize = head_str
                                .lines()
                                .find_map(|l: &str| {
                                    l.strip_prefix("content-length:")
                                        .and_then(|v: &str| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            expected_total = Some(end + 4 + cl);
                        }
                        if let Some(total) = expected_total
                            && req_bytes.len() >= total
                        {
                            break;
                        }
                    }
                    let _: Result<(), io::Error> = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _: Result<(), io::Error> = stream.shutdown().await;
                    return;
                }
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let _: Result<(), io::Error> = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                    )
                    .await;
                let action: usize = act_ref.load(Ordering::SeqCst);
                if action == 0 {
                    let _: Result<(), io::Error> = stream.shutdown().await;
                    return;
                }
                if action == 5 {
                    let mut one: [u8; 1] = [0u8; 1];
                    let _: Result<usize, io::Error> = stream.read(&mut one).await;
                    return;
                }
                if action == 6 {
                    sleep(Duration::from_millis(300)).await;
                    return;
                }
                let Ok(n2) = stream.read(&mut buf).await else {
                    return;
                };
                if n2 == 0 {
                    return;
                }
                match action {
                    1 => {
                        sleep(Duration::from_millis(200)).await;
                    }
                    2 => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                    }
                    3 | 4 => {
                        let _: Result<(), io::Error> = stream.write_all(b"H").await;
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    _ => {}
                }
            });
        }
    });
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(0, Ordering::SeqCst);
    let sync_redial_ok: HttpResponse = tokio::task::spawn_blocking(move || {
        let r1: HttpResponse = RequestBuilder::new()
            .get(format!("http://127.0.0.1:{pool_port}/p1"))
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap();
        assert_eq!(r1.text(), "ok");
        thread::sleep(Duration::from_millis(20));
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{pool_port}/p2"))
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_redial_ok.text(), "ok");
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(1, Ordering::SeqCst);
    let sync_pooled_timeout: Result<HttpResponse, RequestError> =
        tokio::task::spawn_blocking(move || {
            let r1: HttpResponse = RequestBuilder::new()
                .get(format!("http://127.0.0.1:{pool_port}/t1"))
                .keep_alive(true)
                .timeout(80)
                .send()
                .unwrap();
            assert_eq!(r1.text(), "ok");
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{pool_port}/t2"))
                .keep_alive(true)
                .timeout(80)
                .send()
        })
        .await
        .unwrap();
    assert!(matches!(
        sync_pooled_timeout,
        Err(RequestError::ReadTimeout(_))
    ));
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(2, Ordering::SeqCst);
    assert!(
        tokio::task::spawn_blocking(move || {
            let r1: HttpResponse = RequestBuilder::new()
                .get(format!("http://127.0.0.1:{pool_port}/f1"))
                .keep_alive(true)
                .timeout(2000)
                .send()
                .unwrap();
            assert_eq!(r1.text(), "ok");
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{pool_port}/f2"))
                .keep_alive(true)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(2, Ordering::SeqCst);
    let a_f1: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{pool_port}/af1"))
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_f1.text(), "ok");
    assert!(
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{pool_port}/af2"))
            .keep_alive(true)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(3, Ordering::SeqCst);
    let sync_get_partial: HttpResponse = tokio::task::spawn_blocking(move || {
        let r1: HttpResponse = RequestBuilder::new()
            .get(format!("http://127.0.0.1:{pool_port}/gp1"))
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap();
        assert_eq!(r1.text(), "ok");
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{pool_port}/gp2"))
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_get_partial.text(), "ok");
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(3, Ordering::SeqCst);
    let a_gp1: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{pool_port}/agp1"))
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_gp1.text(), "ok");
    let a_gp2: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{pool_port}/agp2"))
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_gp2.text(), "ok");
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(4, Ordering::SeqCst);
    assert!(
        tokio::task::spawn_blocking(move || {
            let r1: HttpResponse = RequestBuilder::new()
                .get(format!("http://127.0.0.1:{pool_port}/pp1"))
                .keep_alive(true)
                .timeout(2000)
                .send()
                .unwrap();
            assert_eq!(r1.text(), "ok");
            RequestBuilder::new()
                .post(format!("http://127.0.0.1:{pool_port}/pp2"))
                .keep_alive(true)
                .timeout(2000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(4, Ordering::SeqCst);
    let a_pp1: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{pool_port}/app1"))
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_pp1.text(), "ok");
    assert!(
        RequestBuilder::new()
            .post(format!("http://127.0.0.1:{pool_port}/app2"))
            .keep_alive(true)
            .timeout(2000)
            .send_async()
            .await
            .is_err()
    );
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(5, Ordering::SeqCst);
    let big_w_sync: Vec<u8> = big_body.clone();
    let sync_write_redial: HttpResponse = tokio::task::spawn_blocking(move || {
        let r1: HttpResponse = RequestBuilder::new()
            .get(format!("http://127.0.0.1:{pool_port}/w1"))
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap();
        assert_eq!(r1.text(), "ok");
        RequestBuilder::new()
            .post(format!("http://127.0.0.1:{pool_port}/w2"))
            .body(big_w_sync)
            .keep_alive(true)
            .timeout(2000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sync_write_redial.text(), "ok");
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(5, Ordering::SeqCst);
    let a_w1: HttpResponse = RequestBuilder::new()
        .get(format!("http://127.0.0.1:{pool_port}/aw1"))
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_w1.text(), "ok");
    let a_w2: HttpResponse = RequestBuilder::new()
        .post(format!("http://127.0.0.1:{pool_port}/aw2"))
        .body(big_body.clone())
        .keep_alive(true)
        .timeout(2000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_w2.text(), "ok");
    pool_conn_idx.store(0, Ordering::SeqCst);
    second_action.store(6, Ordering::SeqCst);
    let sync_write_timeout: Result<HttpResponse, RequestError> =
        tokio::task::spawn_blocking(move || {
            let r1: HttpResponse = RequestBuilder::new()
                .get(format!("http://127.0.0.1:{pool_port}/wt1"))
                .keep_alive(true)
                .timeout(50)
                .send()
                .unwrap();
            assert_eq!(r1.text(), "ok");
            RequestBuilder::new()
                .post(format!("http://127.0.0.1:{pool_port}/wt2"))
                .body(big_body)
                .keep_alive(true)
                .timeout(50)
                .send()
        })
        .await
        .unwrap();
    assert!(matches!(
        sync_write_timeout,
        Err(RequestError::ReadTimeout(_))
    ));
    pool_srv.abort();
    let closed_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port: u16 = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    assert!(
        RequestBuilder::new()
            .get(format!("http://127.0.0.1:{closed_port}/"))
            .send_async()
            .await
            .is_err()
    );
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(format!("http://127.0.0.1:{closed_port}/"))
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get("http://nonexistent.invalid:80/")
                .connect_timeout(500)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
}

#[tokio::test]
async fn test_h2_pooled_non_idempotent_post_does_not_retry_on_reset() {
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        let (tcp, _): (http_type::tokio::net::TcpStream, SocketAddr) =
            listener.accept().await.unwrap();
        let mut conn: Connection<net::TcpStream, Bytes> = h2::server::handshake(tcp).await.unwrap();
        let mut req_idx: usize = 0;
        while let Some(Ok((_req, mut respond))) = conn.accept().await {
            req_idx += 1;
            if req_idx == 1 {
                let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
                if let Ok(mut send) = respond.send_response(resp, false) {
                    let _: Result<(), h2::Error> =
                        send.send_data(Bytes::from_static(b"warm"), true);
                }
            } else {
                respond.send_reset(h2::Reason::CANCEL);
                break;
            }
        }
    });
    let warm: HttpResponse = RequestBuilder::new()
        .get(format!("http://{addr}/warm"))
        .http2_only()
        .keep_alive(true)
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(warm.get_status_code(), 200);
    assert_eq!(warm.text_strict().unwrap(), "warm");
    let post_res: Result<HttpResponse, RequestError> = RequestBuilder::new()
        .post(format!("http://{addr}/no-retry"))
        .http2_only()
        .keep_alive(true)
        .body_text("payload")
        .timeout(3000)
        .send_async()
        .await;
    assert!(post_res.is_err());
    let _: Result<(), JoinError> = server.await;
}

#[tokio::test]
async fn test_oversize_fixed_and_close_responses_sync_and_async() {
    let payload: Vec<u8> = vec![b'Z'; 70_000];
    let payload_srv: Vec<u8> = payload.clone();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        for idx in 0..4usize {
            let (mut stream, _): (http_type::tokio::net::TcpStream, SocketAddr) =
                listener.accept().await.unwrap();
            let mut req_buf: [u8; 512] = [0u8; 512];
            let _: usize = stream.read(&mut req_buf).await.unwrap();
            if idx % 2 == 0 {
                let head: String = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_srv.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
            } else {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            stream.write_all(&payload_srv).await.unwrap();
            let _: Result<(), io::Error> = stream.shutdown().await;
        }
    });
    let url: String = format!("http://{addr}/big");
    let a_fixed: HttpResponse = RequestBuilder::new()
        .get(&url)
        .keep_alive(false)
        .timeout(5000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_fixed.get_body().len(), payload.len());
    let a_close: HttpResponse = RequestBuilder::new()
        .get(&url)
        .keep_alive(false)
        .timeout(5000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(a_close.get_body().len(), payload.len());
    let url_s1: String = url.clone();
    let s_fixed: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(url_s1)
            .keep_alive(false)
            .timeout(5000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(s_fixed.get_body().len(), payload.len());
    let s_close: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get(url)
            .keep_alive(false)
            .timeout(5000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(s_close.get_body().len(), payload.len());
    server.await.unwrap();
}

#[tokio::test]
async fn test_round9_parse_url_fast_and_h2_static_request_headers() {
    let upper_http: FastUrlParts<'_> = parse_url_fast("HTTP://x.example.com:8/a").unwrap();
    assert!(!upper_http.is_https);
    assert_eq!(upper_http.port, 8);
    let upper_https: FastUrlParts<'_> = parse_url_fast("HTTPS://a.x.example.com:88/b").unwrap();
    assert!(upper_https.is_https);
    assert_eq!(upper_https.port, 88);
    assert!(parse_url_fast("ftp://example.com/").is_none());
    assert!(parse_url_fast("http://xn--bcher-kva.example/").is_none());
    assert!(parse_url_fast("http://sub.xn--bcher-kva.example/").is_none());
    assert_eq!(parse_status_code(b"2a0"), 0);
    assert_eq!(parse_status_code(b"20a"), 0);
    assert_eq!(parse_status_code(b"a00"), 0);
    let mut wire_short_port: Vec<u8> = Vec::new();
    let mut req_port: HttpRequest = HttpRequest::post("http://127.0.0.1:8/p");
    req_port.set_body(Body {
        bytes: b"123456789012".to_vec(),
    });
    build_wire_request_parts_into(
        &req_port,
        &FastUrlParts {
            is_https: false,
            host: "127.0.0.1",
            port: 8,
            path: "/p",
            query: "",
        },
        "POST",
        false,
        "HTTP/1.1",
        &mut wire_short_port,
    );
    assert!(
        wire_short_port
            .starts_with(b"POST /p HTTP/1.1\r\nhost: 127.0.0.1:8\r\ncontent-length: 12\r\n")
    );
    let mut req_custom: HttpRequest = HttpRequest::post("http://127.0.0.1:88/p");
    req_custom
        .set_header("x-len4", "1")
        .set_header("x-len6", "2")
        .set_header("x-len-ten1", "3")
        .set_header("x-len-fourteen", "4")
        .set_body(Body {
            bytes: b"1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890".to_vec(),
        });
    let mut wire_custom: Vec<u8> = Vec::new();
    build_wire_request_parts_into(
        &req_custom,
        &FastUrlParts {
            is_https: false,
            host: "127.0.0.1",
            port: 88,
            path: "/p",
            query: "",
        },
        "POST",
        false,
        "HTTP/1.1",
        &mut wire_custom,
    );
    let wire_text: &str = from_utf8(&wire_custom).unwrap();
    assert!(wire_text.contains("host: 127.0.0.1:88\r\n"));
    assert!(wire_text.contains("content-length: 100\r\n"));
    let _h2_guard: SemaphorePermit<'_> = H2_POOL_TEST_SEM.acquire().await.unwrap();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server: JoinHandle<()> = spawn(async move {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut conn) = h2::server::handshake(socket).await else {
            return;
        };
        while let Some(Ok((_req, mut respond))) = conn.accept().await {
            let resp: Response<()> = Response::builder().status(200).body(()).unwrap();
            let _: bool = respond.send_response(resp, true).is_ok();
        }
    });
    let mut h2_req: HttpRequest = HttpRequest::get(format!("http://{addr}/h2"));
    let mut cfg: RequestConfig = RequestConfig::default();
    cfg.set_http_version(HttpVersion::Http2);
    cfg.set_timeout(5000);
    h2_req
        .set_config(cfg)
        .set_header("host", "ignored")
        .set_header("upgrade", "h2c")
        .set_header("connection", "keep-alive")
        .set_header("keep-alive", "timeout=5")
        .set_header("transfer-encoding", "chunked")
        .set_header("accept", "*/*")
        .set_header("cookie", "a=1")
        .set_header("origin", "https://example.test")
        .set_header("user-agent", "test-ua")
        .set_header("content-type", "application/json")
        .set_header("authorization", "Bearer tok")
        .set_header("cache-control", "no-cache")
        .set_header("accept-encoding", "gzip")
        .set_header("x-44", "1")
        .set_header("x-77777", "1")
        .set_header("x-10101010", "1")
        .set_header("x-171717171717171", "1")
        .set_header("x-6666", "1")
        .set_header("x-1212121212", "1")
        .set_header("x-13131313131", "1")
        .set_header("x-1515151515151", "1")
        .set_header("x-custom", "ok");
    let h2_resp: HttpResponse = h2_req.send_async().await.unwrap();
    assert_eq!(h2_resp.get_status_code(), 200);
    remove_h2_sender(PoolLookup {
        is_https: false,
        host: "127.0.0.1",
        port: addr.port(),
        proxy: None,
        root_fp: 0,
        sync_timeout_ms: 0,
    });
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_interim_plus_complete_chunked_and_h2_content_length_multi_frame() {
    let sync_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sync_addr: SocketAddr = sync_listener.local_addr().unwrap();
    let sync_srv: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (net::TcpStream, SocketAddr) = sync_listener.accept().await.unwrap();
        let mut buf: [u8; 512] = [0u8; 512];
        let _: usize = stream.read(&mut buf).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let sync_url: String = format!("http://{sync_addr}/interim-chunked");
    let sync_client: thread::JoinHandle<HttpResponse> = thread::spawn(move || {
        let mut sync_req: HttpRequest = RequestBuilder::new().get(sync_url).timeout(2000).build();
        sync_req.send().unwrap()
    });
    let sync_resp: HttpResponse = sync_client.join().unwrap();
    assert_eq!(sync_resp.bytes(), b"hello");
    sync_srv.await.unwrap();
    let trail_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trail_addr: SocketAddr = trail_listener.local_addr().unwrap();
    let trail_srv: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (net::TcpStream, SocketAddr) = trail_listener.accept().await.unwrap();
        let mut buf: [u8; 512] = [0u8; 512];
        let _: usize = stream.read(&mut buf).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\nEXTRA",
            )
            .await
            .unwrap();
    });
    let trail_url: String = format!("http://{trail_addr}/trail-chunked");
    let trail_client: thread::JoinHandle<HttpResponse> = thread::spawn(move || {
        let mut trail_req: HttpRequest = RequestBuilder::new().get(trail_url).timeout(2000).build();
        trail_req.send().unwrap()
    });
    let trail_resp: HttpResponse = trail_client.join().unwrap();
    assert_eq!(trail_resp.bytes(), b"hello");
    trail_srv.await.unwrap();
    let async_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let async_addr: SocketAddr = async_listener.local_addr().unwrap();
    let async_srv: JoinHandle<()> = spawn(async move {
        let (mut stream, _): (net::TcpStream, SocketAddr) = async_listener.accept().await.unwrap();
        let mut buf: [u8; 512] = [0u8; 512];
        let _: usize = stream.read(&mut buf).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nworld\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let mut async_req: HttpRequest = RequestBuilder::new()
        .get(format!("http://{async_addr}/interim-chunked"))
        .timeout(2000)
        .build();
    let async_resp: HttpResponse = async_req.send_async().await.unwrap();
    assert_eq!(async_resp.bytes(), b"world");
    async_srv.await.unwrap();
    let h2_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr: SocketAddr = h2_listener.local_addr().unwrap();
    let h2_srv: JoinHandle<()> = spawn(async move {
        let (tcp, _): (net::TcpStream, SocketAddr) = h2_listener.accept().await.unwrap();
        let mut conn: Connection<net::TcpStream, Bytes> = h2::server::handshake(tcp).await.unwrap();
        if let Some(Ok((_req, mut respond))) = conn.accept().await {
            let mut resp: Response<()> = Response::new(());
            resp.headers_mut().insert(
                HeaderName::from_static(CONTENT_LENGTH),
                HeaderValue::from_static("10"),
            );
            let mut send: SendStream<Bytes> = respond.send_response(resp, false).unwrap();
            send.send_data(Bytes::from_static(b"hello"), false).unwrap();
            send.send_data(Bytes::from_static(b"world"), true).unwrap();
        }
        while conn.accept().await.is_some() {}
    });
    let mut h2_req: HttpRequest = RequestBuilder::new()
        .get(format!("http://{h2_addr}/multi-frame"))
        .header("range", "bytes=0-9")
        .header("referer", "https://example.com/")
        .header("x-request-id", "req-123")
        .header("if-none-match", "\"v1\"")
        .header("content-length", "0")
        .header(
            "content-digest",
            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        )
        .header("accept-language", "en-US")
        .header("content-encoding", "identity")
        .header("x-foo", "len5")
        .header("x-custom-hdr14", "len14")
        .header("x-custom-hdr-016", "len16")
        .http2_only()
        .timeout(2000)
        .build();
    let h2_resp: HttpResponse = h2_req.send_async().await.unwrap();
    assert_eq!(h2_resp.bytes(), b"helloworld");
    remove_h2_sender(PoolLookup {
        is_https: false,
        host: "127.0.0.1",
        port: h2_addr.port(),
        proxy: None,
        root_fp: 0,
        sync_timeout_ms: 0,
    });
    h2_srv.abort();
    let fast_long_url: FastUrlParts<'_> = parse_url_fast(
        "https://api.example.com/api/v1/organizations/acme-corp/resources/items?filter=active&sort=updated_at_desc&limit=100",
    )
    .unwrap();
    assert_eq!(
        fast_long_url.path,
        "/api/v1/organizations/acme-corp/resources/items"
    );
    assert!(
        parse_url_fast(
            "https://api.example.com/api/v1/organizations/acme.corp/path?query=good_long_param_1234567890"
        )
        .is_some()
    );
    assert!(
        parse_url_fast(
            "https://api.example.com/api/v1/organizations/acme-corp/path?query=bad_long_param_12345<script>"
        )
        .is_none()
    );
    let mut bad_hdr_sync: HttpRequest = HttpRequest::get("http://127.0.0.1:9/test");
    bad_hdr_sync.set_header("bad header", "v");
    assert!(bad_hdr_sync.send().is_err());
    let mut bad_hdr_async: HttpRequest = HttpRequest::get("http://127.0.0.1:9/test");
    bad_hdr_async.set_header("bad header", "v");
    assert!(bad_hdr_async.send_async().await.is_err());
    let big_body: String = "x".repeat(600);
    let big_req: HttpRequest = RequestBuilder::new()
        .post("http://127.0.0.1:8080/big")
        .header("x-big", "y".repeat(600))
        .body(big_body)
        .build();
    let big_target: FastUrlParts<'_> = parse_url_fast(big_req.get_url()).unwrap();
    let mut big_wire: Vec<u8> = Vec::new();
    build_wire_request_parts_into(
        &big_req,
        &big_target,
        "POST",
        false,
        "HTTP/1.1",
        &mut big_wire,
    );
    assert!(big_wire.len() > 1000);
    let mut bad_wire: Vec<u8> = Vec::new();
    build_wire_request_parts_into(
        &bad_hdr_async,
        &big_target,
        "GET",
        false,
        "HTTP/1.1",
        &mut bad_wire,
    );
    assert!(bad_wire.is_empty());
    let oversize_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oversize_addr: SocketAddr = oversize_listener.local_addr().unwrap();
    let oversize_port: u16 = oversize_addr.port();
    let oversize_async: AsyncClientTransport = AsyncClientTransport::Tcp(
        http_type::tokio::net::TcpStream::connect(oversize_addr)
            .await
            .unwrap(),
    );
    put_async_h1_conn(
        false,
        "oversize.invalid",
        oversize_port,
        None,
        0,
        AsyncH1Conn {
            stream: oversize_async,
            read_buf: Vec::with_capacity(CLIENT_MAX_POOLED_BUFFER_CAP + 64),
        },
    );
    let taken_async: AsyncH1Conn =
        take_async_h1_conn(false, "oversize.invalid", oversize_port, None, 0).unwrap();
    assert_eq!(taken_async.read_buf.capacity(), 0);
    let oversize_sync: SyncClientTransport =
        SyncClientTransport::Tcp(TcpStream::connect(oversize_addr).unwrap());
    put_sync_h1_conn(
        false,
        "oversize.invalid",
        oversize_port,
        None,
        0,
        0,
        SyncH1Conn {
            stream: oversize_sync,
            read_buf: Vec::with_capacity(CLIENT_MAX_POOLED_BUFFER_CAP + 64),
        },
    );
    let taken_sync: SyncH1Conn =
        take_sync_h1_conn(false, "oversize.invalid", oversize_port, None, 0, 0).unwrap();
    assert_eq!(taken_sync.read_buf.capacity(), 0);
}
