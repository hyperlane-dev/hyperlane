use super::*;

#[derive(Clone, Copy, Default)]
struct EchoClientIpRoute;

impl ServerHook for EchoClientIpRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let label: String = ClientIp::from_context(ctx)
            .map(|c: ClientIp| format!("{}|via_proxy={}", c.get_ip(), c.get_via_proxy()))
            .unwrap_or_else(|| "none".to_owned());
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(label.into_bytes());
        let wire: ResponseData = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener =
        TcpListener::bind(("127.0.0.1", 0)).map_err(|e: io::Error| format!("bind failed: {e}"))?;
    let port: u16 = listener
        .local_addr()
        .map_err(|e: io::Error| format!("local_addr failed: {e}"))?
        .port();
    let mut cfg: ServerConfig = ServerConfig::default();
    cfg.set_address(format!("127.0.0.1:{port}"))
        .set_protocol(ServerProtocol::Http1);
    server.server_config(cfg);
    drop(listener);
    let control: ServerControlHook = server
        .run()
        .await
        .map_err(|e: Box<ServerError>| format!("run failed: {e}"))?;
    Ok((control, port))
}

async fn send_raw(port: u16, req: &str) -> Result<String, String> {
    let res: Result<io::Result<Vec<u8>>, Elapsed> = timeout(Duration::from_secs(5), async {
        let mut conn: TcpStream = TcpStream::connect(("127.0.0.1", port)).await?;
        conn.write_all(req.as_bytes()).await?;
        let mut out: Vec<u8> = Vec::new();
        conn.read_to_end(&mut out).await?;
        Ok(out)
    })
    .await;
    let bytes: Vec<u8> = res
        .map_err(|_: Elapsed| "timeout".to_owned())?
        .map_err(|e: io::Error| format!("io error: {e}"))?;
    from_utf8(&bytes)
        .map(|s: &str| s.to_owned())
        .map_err(|e: Utf8Error| format!("utf8 error: {e}"))
}

#[test]
fn test_ip_filter_cidr_canonicalization_and_radix_lookup() {
    let mapped_v6: IpAddr = IpAddr::from_str("::ffff:10.20.30.40").unwrap();
    assert_eq!(
        canonicalize_ip(mapped_v6),
        IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))
    );
    let net_from_mapped: IpNet = IpNet::parse("::ffff:10.0.0.0/104").unwrap();
    assert!(net_from_mapped.contains(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 2))));
    assert!(net_from_mapped.contains(mapped_v6));
    assert!(!net_from_mapped.contains(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
    let nets: Vec<IpNet> = vec![
        IpNet::parse("10.0.0.0/8").unwrap(),
        IpNet::parse("192.168.10.42/32").unwrap(),
        IpNet::parse("2001:db8::/32").unwrap(),
        IpNet::parse("2001:db8::1").unwrap(),
        IpNet::parse("128.0.0.0/2").unwrap(),
    ];
    let table: CidrTable = CidrTable::from_nets(&nets);
    assert_eq!(table.len(), 5usize);
    assert!(table.contains(IpAddr::from_str("10.1.2.3").unwrap()));
    assert!(table.contains(IpAddr::from_str("::ffff:10.1.2.3").unwrap()));
    assert!(table.contains(IpAddr::from_str("192.168.10.42").unwrap()));
    assert!(!table.contains(IpAddr::from_str("192.168.10.43").unwrap()));
    assert!(table.contains(IpAddr::from_str("2001:db8:abcd::1").unwrap()));
    assert!(!table.contains(IpAddr::from_str("2001:db9::1").unwrap()));
    assert!(table.contains(IpAddr::from_str("191.255.255.255").unwrap()));
    assert!(!table.contains(IpAddr::from_str("192.0.0.1").unwrap()));
    assert!(IpNet::parse("10.0.0.1/33").is_err());
    assert!(IpNet::parse("::1/129").is_err());
    assert!(IpNet::parse("").is_err());
}

#[test]
fn test_ip_filter_anti_spoofing_right_to_left_proxy_peeling() {
    let cfg: IpFilterConfig = IpFilterConfig::default()
        .with_trusted_proxies(["10.0.0.0/8", "172.16.0.0/12"])
        .unwrap()
        .with_denylist(["203.0.113.99/32"])
        .unwrap()
        .with_allowlist(["198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"])
        .unwrap()
        .with_exempt_paths(["/healthz"])
        .with_exempt_prefixes(["/public"]);
    let compiled: CompiledIpFilter = CompiledIpFilter::compile(cfg);
    let mut spoof_ctx: Context = Context::default();
    spoof_ctx
        .get_mut_request()
        .set_path("/api".to_owned())
        .get_mut_headers()
        .insert(
            X_FORWARDED_FOR.to_owned(),
            VecDeque::from(["198.51.100.10".to_owned()]),
        );
    let untrusted_peer: IpAddr = IpAddr::from_str("203.0.113.99").unwrap();
    let d_spoof: IpFilterDecision = compiled.evaluate(Some(untrusted_peer), &mut spoof_ctx);
    assert_eq!(d_spoof.get_action(), IpFilterAction::Deny);
    assert_eq!(
        ClientIp::from_context(&spoof_ctx).unwrap().get_ip(),
        untrusted_peer
    );
    assert!(!ClientIp::from_context(&spoof_ctx).unwrap().get_via_proxy());
    let mut chain_ctx: Context = Context::default();
    chain_ctx
        .get_mut_request()
        .set_path("/api".to_owned())
        .get_mut_headers()
        .insert(
            X_FORWARDED_FOR.to_owned(),
            VecDeque::from(["198.51.100.5, 203.0.113.99, 10.0.0.5, 172.16.0.2".to_owned()]),
        );
    let d_chain: IpFilterDecision =
        compiled.evaluate(Some(IpAddr::from_str("10.0.0.1").unwrap()), &mut chain_ctx);
    assert_eq!(d_chain.get_action(), IpFilterAction::Deny);
    assert_eq!(
        ClientIp::from_context(&chain_ctx).unwrap().get_ip(),
        IpAddr::from_str("203.0.113.99").unwrap()
    );
    assert!(ClientIp::from_context(&chain_ctx).unwrap().get_via_proxy());
    let mut fwd_ctx: Context = Context::default();
    fwd_ctx
        .get_mut_request()
        .set_path("/api".to_owned())
        .get_mut_headers()
        .insert(
            FORWARDED.to_owned(),
            VecDeque::from(
                ["for=\"[2001:db8::42]:443\";proto=https, for=10.1.2.3:8080".to_owned()],
            ),
        );
    let d_fwd: IpFilterDecision =
        compiled.evaluate(Some(IpAddr::from_str("10.0.0.1").unwrap()), &mut fwd_ctx);
    assert_eq!(d_fwd.get_action(), IpFilterAction::Allow);
    assert_eq!(
        ClientIp::from_context(&fwd_ctx).unwrap().get_ip(),
        IpAddr::from_str("2001:db8::42").unwrap()
    );
    let mut exempt_ctx: Context = Context::default();
    exempt_ctx
        .get_mut_request()
        .set_path("/public/docs".to_owned());
    let d_exempt: IpFilterDecision = compiled.evaluate(
        Some(IpAddr::from_str("203.0.113.99").unwrap()),
        &mut exempt_ctx,
    );
    assert_eq!(d_exempt.get_action(), IpFilterAction::Exempt);
}

#[tokio::test]
async fn test_ip_filter_end_to_end_hyperlane_server() -> Result<(), String> {
    let mut unconfigured_server: Server = Server::default();
    unconfigured_server
        .request_middleware::<IpFilterHook>()
        .route::<EchoClientIpRoute>("/echo");
    let (ctrl0, port0): (ServerControlHook, u16) = start_server(&mut unconfigured_server).await?;
    let resp0: String = send_raw(
        port0,
        "GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    ctrl0.shutdown().await;
    ctrl0.wait().await;
    assert!(resp0.starts_with("HTTP/1.1 200 OK"), "got: {resp0}");
    assert!(resp0.ends_with("none"), "got: {resp0}");
    let cfg: IpFilterConfig = IpFilterConfig::default()
        .with_trusted_proxies(["127.0.0.1/32"])
        .map_err(|e: IpFilterError| e.to_string())?
        .with_denylist(["198.51.100.66/32"])
        .map_err(|e: IpFilterError| e.to_string())?
        .with_exempt_paths(["/healthz"])
        .with_reject_response(
            HttpStatus::Forbidden,
            "text/plain; charset=utf-8",
            b"blocked-ip".to_vec(),
        );
    let _: &IpFilterPlugin = IpFilterPlugin::init(cfg);
    let mut server: Server = Server::default();
    server
        .request_middleware::<IpFilterHook>()
        .route::<EchoClientIpRoute>("/echo")
        .route::<EchoClientIpRoute>("/healthz");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let ok_resp: String = send_raw(
        port,
        "GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.7, 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let deny_resp: String = send_raw(
        port,
        "GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.66\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let exempt_resp: String = send_raw(
        port,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.66\r\nConnection: close\r\n\r\n",
    )
    .await?;
    ctrl.shutdown().await;
    ctrl.wait().await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
    assert!(
        ok_resp.ends_with("203.0.113.7|via_proxy=true"),
        "got: {ok_resp}"
    );
    assert!(
        deny_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "got: {deny_resp}"
    );
    assert!(deny_resp.ends_with("blocked-ip"), "got: {deny_resp}");
    assert!(
        exempt_resp.starts_with("HTTP/1.1 200 OK"),
        "got: {exempt_resp}"
    );
    Ok(())
}

#[test]
fn bench_ip_filter_radix_lookup_throughput() {
    let mut nets: Vec<IpNet> = Vec::with_capacity(4096);
    for a in 0..16u8 {
        for b in 0..255u8 {
            nets.push(IpNet::V4 {
                network: u32::from(Ipv4Addr::new(10, a, b, 1)),
                mask: u32::MAX,
                prefix_len: 32,
            });
        }
    }
    nets.push(IpNet::parse("192.168.0.0/16").unwrap());
    let table: CidrTable = CidrTable::from_nets(&nets);
    let probes: [IpAddr; 4] = [
        IpAddr::V4(Ipv4Addr::new(10, 7, 128, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 55, 12)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::from_str("::ffff:10.7.128.1").unwrap(),
    ];
    let iters: usize = 500_000;
    let start: Instant = Instant::now();
    let mut hits: usize = 0;
    for i in 0..iters {
        if table.contains(black_box(probes[i & 3])) {
            hits += 1;
        }
    }
    let elapsed_ns: u128 = start.elapsed().as_nanos();
    let ns_per_op: f64 = elapsed_ns as f64 / iters as f64;
    let ops_per_sec: f64 = 1e9 / ns_per_op;
    assert_eq!(hits, iters * 3 / 4);
    println!(
        "[bench] ip_filter CidrTable::contains (4097 CIDRs): {:.2} ns/op ({:.2}M ops/sec)",
        ns_per_op,
        ops_per_sec / 1e6
    );
}
