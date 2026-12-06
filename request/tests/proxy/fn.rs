use super::*;

#[test]
fn test_proxy_http_sets_http_variant() {
    let proxy: Proxy = Proxy::http("127.0.0.1", 7890u16);
    assert_eq!(proxy.proxy_type, ProxyType::Http);
    assert_eq!(proxy.host, "127.0.0.1");
    assert_eq!(proxy.port, 7890u16);
    assert!(proxy.username.is_none());
    assert!(proxy.password.is_none());
}

#[test]
fn test_proxy_https_sets_https_variant() {
    let proxy: Proxy = Proxy::https("proxy.example.com", 443u16);
    assert_eq!(proxy.proxy_type, ProxyType::Https);
    assert_eq!(proxy.host, "proxy.example.com");
    assert_eq!(proxy.port, 443u16);
    assert!(proxy.username.is_none());
    assert!(proxy.password.is_none());
}

#[test]
fn test_proxy_socks5_sets_socks5_variant() {
    let proxy: Proxy = Proxy::socks5("127.0.0.1", 1080u16);
    assert_eq!(proxy.proxy_type, ProxyType::Socks5);
    assert_eq!(proxy.host, "127.0.0.1");
    assert_eq!(proxy.port, 1080u16);
    assert!(proxy.username.is_none());
    assert!(proxy.password.is_none());
}

#[test]
fn test_proxy_accepts_owned_string_host() {
    let proxy: Proxy = Proxy::http(String::from("owned.host"), 1u16);
    assert_eq!(proxy.host, "owned.host");
}

#[test]
fn test_proxy_auth_sets_username_and_password() {
    let proxy: Proxy = Proxy::socks5("127.0.0.1", 1080u16).auth("user", "pass");
    assert_eq!(proxy.username, Some("user".to_string()));
    assert_eq!(proxy.password, Some("pass".to_string()));
    assert_eq!(proxy.proxy_type, ProxyType::Socks5);
}

#[test]
fn test_proxy_auth_overwrites_previous_credentials() {
    let proxy: Proxy = Proxy::http("h", 1u16)
        .auth("first", "one")
        .auth("second", "two");
    assert_eq!(proxy.username, Some("second".to_string()));
    assert_eq!(proxy.password, Some("two".to_string()));
}

#[test]
fn test_proxy_type_is_copy_and_eq() {
    let proxy: Proxy = Proxy::https("h", 2u16);
    let copied: ProxyType = proxy.proxy_type;
    assert_eq!(copied, ProxyType::Https);
    assert_eq!(proxy.proxy_type, copied);
}

#[test]
fn test_proxy_type_variants_are_distinct() {
    assert_ne!(ProxyType::Http, ProxyType::Https);
    assert_ne!(ProxyType::Https, ProxyType::Socks5);
    assert_ne!(ProxyType::Http, ProxyType::Socks5);
}

#[test]
fn test_proxy_equality_compares_every_field() {
    assert_eq!(Proxy::http("h", 1u16), Proxy::http("h", 1u16));
    assert_ne!(Proxy::http("h", 1u16), Proxy::https("h", 1u16));
    assert_ne!(Proxy::http("h", 1u16), Proxy::http("h2", 1u16));
    assert_ne!(Proxy::http("h", 1u16), Proxy::http("h", 2u16));
    assert_ne!(
        Proxy::http("h", 1u16),
        Proxy::http("h", 1u16).auth("u", "p")
    );
}

#[test]
fn test_proxy_clone_preserves_credentials() {
    let proxy: Proxy = Proxy::socks5("h", 5u16).auth("u", "p");
    let cloned: Proxy = proxy.clone();
    assert_eq!(cloned, proxy);
    assert_eq!(cloned.username, Some("u".to_string()));
    assert_eq!(cloned.password, Some("p".to_string()));
}

#[tokio::test]
async fn test_http_proxy_sync_and_async_success_auth_preread_and_errors() {
    let proxy_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr: SocketAddr = proxy_listener.local_addr().unwrap();
    let proxy_port: u16 = proxy_addr.port();
    let mode_idx: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let mode_srv: Arc<AtomicUsize> = Arc::clone(&mode_idx);
    let proxy_srv: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = proxy_listener.accept().await else {
                break;
            };
            let current: usize = mode_srv.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                let mut req_buf: Vec<u8> = Vec::new();
                let mut tmp: [u8; 512] = [0u8; 512];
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
                match current {
                    0 | 1 => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let mut inner: [u8; 512] = [0u8; 512];
                        let _: usize = stream.read(&mut inner).await.unwrap_or(0);
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nproxy")
                            .await;
                    }
                    2 | 3 => {
                        let req_str: String = String::from_utf8_lossy(&req_buf).into_owned();
                        assert!(req_str.contains("Proxy-Authorization: Basic "));
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.0 200 OK\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\npre")
                            .await;
                        let mut inner: [u8; 512] = [0u8; 512];
                        let _: usize = stream.read(&mut inner).await.unwrap_or(0);
                    }
                    4 | 5 => {
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
                            .await;
                    }
                    6 | 7 => {
                        let _: Result<(), io::Error> =
                            stream.write_all(b"HTTP/2.0 200 OK\r\n\r\n").await;
                    }
                    8 | 9 => {
                        let _: Result<(), io::Error> =
                            stream.write_all(b"HTTP/1.1 200X\r\n\r\n").await;
                    }
                    10 | 11 => {
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                    _ => {
                        let huge: Vec<u8> = vec![b'X'; MAX_CONNECT_HEAD_BYTES + 64];
                        let _: Result<(), io::Error> = stream.write_all(&huge).await;
                    }
                }
            });
        }
    });
    let r_async: HttpResponse = RequestBuilder::new()
        .get("http://[::1]:80/a")
        .proxy(Proxy::http("127.0.0.1", proxy_port))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_async.text(), "proxy");
    let r_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("http://[::1]:80/a")
            .proxy(Proxy::http("127.0.0.1", proxy_port))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_sync.text(), "proxy");
    let r_pre_async: HttpResponse = RequestBuilder::new()
        .get("http://example.test:80/b")
        .proxy(Proxy::http("127.0.0.1", proxy_port).auth("u", "p"))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_pre_async.text(), "pre");
    let r_pre_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("http://example.test:80/b")
            .proxy(Proxy::http("127.0.0.1", proxy_port).auth("u", "p"))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_pre_sync.text(), "pre");
    for _ in 0..5usize {
        assert!(
            RequestBuilder::new()
                .get("http://example.test/")
                .proxy(Proxy::http("127.0.0.1", proxy_port))
                .timeout(2000)
                .send_async()
                .await
                .is_err()
        );
        let err_sync: Result<HttpResponse, RequestError> =
            http_type::tokio::task::spawn_blocking(move || {
                RequestBuilder::new()
                    .get("http://example.test/")
                    .proxy(Proxy::http("127.0.0.1", proxy_port))
                    .timeout(2000)
                    .send()
            })
            .await
            .unwrap();
        assert!(err_sync.is_err());
    }
    for bad_proxy in [
        Proxy::http("127.0.0.1", proxy_port).auth("bad\ru", "p"),
        Proxy::http("127.0.0.1", proxy_port).auth("u", "bad\rp"),
        Proxy::http("127.0.0.1", proxy_port).auth("u:bad", "p"),
    ] {
        assert!(
            RequestBuilder::new()
                .get("http://example.test/")
                .proxy(bad_proxy.clone())
                .timeout(1000)
                .send_async()
                .await
                .is_err()
        );
        let sync_res: Result<HttpResponse, RequestError> =
            http_type::tokio::task::spawn_blocking(move || {
                RequestBuilder::new()
                    .get("http://example.test/")
                    .proxy(bad_proxy)
                    .timeout(1000)
                    .send()
            })
            .await
            .unwrap();
        assert!(sync_res.is_err());
    }
    proxy_srv.abort();
}

#[tokio::test]
async fn test_socks5_proxy_sync_and_async_all_atyp_auth_and_error_paths() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let port: u16 = addr.port();
    let case_idx: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let case_srv: Arc<AtomicUsize> = Arc::clone(&case_idx);
    let server: JoinHandle<()> = spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let idx: usize = case_srv.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                let mut hdr: [u8; 2] = [0u8; 2];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods: Vec<u8> = vec![0u8; hdr[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                match idx {
                    0 | 1 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x00]).await;
                        let mut req_head: [u8; 4] = [0u8; 4];
                        let _: usize = stream.read_exact(&mut req_head).await.unwrap();
                        let mut skip_ipv4: [u8; 6] = [0u8; 6];
                        let _: usize = stream.read_exact(&mut skip_ipv4).await.unwrap();
                        let _: Result<(), io::Error> = stream
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                            .await;
                        let mut http_req: [u8; 512] = [0u8; 512];
                        let _: usize = stream.read(&mut http_req).await.unwrap_or(0);
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv4")
                            .await;
                    }
                    2 | 3 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x02]).await;
                        let mut ah: [u8; 2] = [0u8; 2];
                        let _: usize = stream.read_exact(&mut ah).await.unwrap();
                        let mut u: Vec<u8> = vec![0u8; ah[1] as usize];
                        let _: usize = stream.read_exact(&mut u).await.unwrap();
                        let mut pl: [u8; 1] = [0u8; 1];
                        let _: usize = stream.read_exact(&mut pl).await.unwrap();
                        let mut p: Vec<u8> = vec![0u8; pl[0] as usize];
                        let _: usize = stream.read_exact(&mut p).await.unwrap();
                        let _: Result<(), io::Error> = stream.write_all(&[0x01, 0x00]).await;
                        let mut req_head: [u8; 4] = [0u8; 4];
                        let _: usize = stream.read_exact(&mut req_head).await.unwrap();
                        let mut skip_v6: [u8; 18] = [0u8; 18];
                        let _: usize = stream.read_exact(&mut skip_v6).await.unwrap();
                        let mut rep: Vec<u8> = vec![0x05, 0x00, 0x00, 0x04];
                        rep.extend_from_slice(&[0u8; 18]);
                        let _: Result<(), io::Error> = stream.write_all(&rep).await;
                        let mut http_req: [u8; 512] = [0u8; 512];
                        let _: usize = stream.read(&mut http_req).await.unwrap_or(0);
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv6")
                            .await;
                    }
                    4 | 5 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x00]).await;
                        let mut req_head: [u8; 4] = [0u8; 4];
                        let _: usize = stream.read_exact(&mut req_head).await.unwrap();
                        let mut dlen: [u8; 1] = [0u8; 1];
                        let _: usize = stream.read_exact(&mut dlen).await.unwrap();
                        let mut skip_dom: Vec<u8> = vec![0u8; dlen[0] as usize + 2];
                        let _: usize = stream.read_exact(&mut skip_dom).await.unwrap();
                        let _: Result<(), io::Error> = stream
                            .write_all(&[0x05, 0x00, 0x00, 0x03, 4, b't', b'e', b's', b't', 0, 80])
                            .await;
                        let mut http_req: [u8; 512] = [0u8; 512];
                        let _: usize = stream.read(&mut http_req).await.unwrap_or(0);
                        let _: Result<(), io::Error> = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndom")
                            .await;
                    }
                    6 | 7 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x04, 0x00]).await;
                    }
                    8 | 9 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0xff]).await;
                    }
                    10 | 11 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x02]).await;
                    }
                    12 | 13 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x02]).await;
                        let mut ah: [u8; 2] = [0u8; 2];
                        let _: usize = stream.read_exact(&mut ah).await.unwrap();
                        let mut u: Vec<u8> = vec![0u8; ah[1] as usize];
                        let _: usize = stream.read_exact(&mut u).await.unwrap();
                        let mut pl: [u8; 1] = [0u8; 1];
                        let _: usize = stream.read_exact(&mut pl).await.unwrap();
                        let mut p: Vec<u8> = vec![0u8; pl[0] as usize];
                        let _: usize = stream.read_exact(&mut p).await.unwrap();
                        let _: Result<(), io::Error> = stream.write_all(&[0x01, 0x01]).await;
                    }
                    14 | 15 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x02]).await;
                        let mut ah: [u8; 2] = [0u8; 2];
                        let _: usize = stream.read_exact(&mut ah).await.unwrap();
                        let mut u: Vec<u8> = vec![0u8; ah[1] as usize];
                        let _: usize = stream.read_exact(&mut u).await.unwrap();
                        let mut pl: [u8; 1] = [0u8; 1];
                        let _: usize = stream.read_exact(&mut pl).await.unwrap();
                        let mut p: Vec<u8> = vec![0u8; pl[0] as usize];
                        let _: usize = stream.read_exact(&mut p).await.unwrap();
                        let _: Result<(), io::Error> = stream.write_all(&[0x02, 0x00]).await;
                    }
                    16 | 17 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x00]).await;
                        let mut req_head: [u8; 10] = [0u8; 10];
                        let _: usize = stream.read_exact(&mut req_head).await.unwrap();
                        let _: Result<(), io::Error> =
                            stream.write_all(&[0x05, 0x05, 0x00, 0x01]).await;
                    }
                    18 | 19 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x00]).await;
                        let mut req_head: [u8; 10] = [0u8; 10];
                        let _: usize = stream.read_exact(&mut req_head).await.unwrap();
                        let _: Result<(), io::Error> =
                            stream.write_all(&[0x04, 0x00, 0x00, 0x01]).await;
                    }
                    20 | 21 => {
                        let _: Result<(), io::Error> = stream.write_all(&[0x05, 0x00]).await;
                        let mut req_head: [u8; 10] = [0u8; 10];
                        let _: usize = stream.read_exact(&mut req_head).await.unwrap();
                        let _: Result<(), io::Error> =
                            stream.write_all(&[0x05, 0x00, 0x00, 0x99]).await;
                    }
                    _ => {
                        let _: Result<(), io::Error> = stream.shutdown().await;
                    }
                }
            });
        }
    });
    let r_v4_async: HttpResponse = RequestBuilder::new()
        .get("http://127.0.0.1:80/")
        .proxy(Proxy::socks5("127.0.0.1", port))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_v4_async.text(), "v4");
    let r_v4_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("http://127.0.0.1:80/")
            .proxy(Proxy::socks5("127.0.0.1", port))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_v4_sync.text(), "v4");
    let r_v6_async: HttpResponse = RequestBuilder::new()
        .get("http://[::1]:80/")
        .proxy(Proxy::socks5("127.0.0.1", port).auth("alice", "pw"))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_v6_async.text(), "v6");
    let r_v6_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("http://[::1]:80/")
            .proxy(Proxy::socks5("127.0.0.1", port).auth("alice", "pw"))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_v6_sync.text(), "v6");
    let r_dom_async: HttpResponse = RequestBuilder::new()
        .get("http://example.test:80/")
        .proxy(Proxy::socks5("127.0.0.1", port))
        .timeout(3000)
        .send_async()
        .await
        .unwrap();
    assert_eq!(r_dom_async.text(), "dom");
    let r_dom_sync: HttpResponse = http_type::tokio::task::spawn_blocking(move || {
        RequestBuilder::new()
            .get("http://example.test:80/")
            .proxy(Proxy::socks5("127.0.0.1", port))
            .timeout(3000)
            .send()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r_dom_sync.text(), "dom");
    for case_num in 0..9usize {
        let proxy: Proxy = if case_num == 3 || case_num == 4 {
            Proxy::socks5("127.0.0.1", port).auth("u", "wrong")
        } else {
            Proxy::socks5("127.0.0.1", port)
        };
        assert!(
            RequestBuilder::new()
                .get("http://127.0.0.1:80/")
                .proxy(proxy.clone())
                .timeout(2000)
                .send_async()
                .await
                .is_err()
        );
        let sync_err: Result<HttpResponse, RequestError> =
            http_type::tokio::task::spawn_blocking(move || {
                RequestBuilder::new()
                    .get("http://127.0.0.1:80/")
                    .proxy(proxy)
                    .timeout(2000)
                    .send()
            })
            .await
            .unwrap();
        assert!(sync_err.is_err());
    }
    let long_domain: String = format!("http://{}.test/", "a".repeat(260));
    assert!(
        RequestBuilder::new()
            .get(&long_domain)
            .proxy(Proxy::socks5("127.0.0.1", port))
            .timeout(1000)
            .send_async()
            .await
            .is_err()
    );
    let long_domain_sync: String = long_domain.clone();
    assert!(
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get(long_domain_sync)
                .proxy(Proxy::socks5("127.0.0.1", port))
                .timeout(1000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get("http://127.0.0.1:80/")
                .proxy(Proxy::socks5("127.0.0.1", port).auth("u".repeat(300), "p"))
                .timeout(1000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        http_type::tokio::task::spawn_blocking(move || {
            RequestBuilder::new()
                .get("http://127.0.0.1:80/")
                .proxy(Proxy::socks5("127.0.0.1", port).auth("u", "p".repeat(300)))
                .timeout(1000)
                .send()
        })
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        RequestBuilder::new()
            .get("http://127.0.0.1:80/")
            .proxy(Proxy::socks5("127.0.0.1", port).auth("u", "p".repeat(300)))
            .timeout(1000)
            .send_async()
            .await
            .is_err()
    );
    server.abort();
}
