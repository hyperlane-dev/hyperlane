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
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

#[derive(Debug)]
struct NoPeerTransport;

impl AsyncRead for NoPeerTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NoPeerTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<io::Result<usize>> {
        task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        task::Poll::Ready(Ok(()))
    }
}

impl Transport for NoPeerTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::new(ErrorKind::Unsupported, "no peer"))
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::new(ErrorKind::Unsupported, "no local"))
    }
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e: io::Error| format!("bind failed: {e}"))?;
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

fn run_subprocess_test(exact_name: &str) {
    let exe: PathBuf = env::current_exe().unwrap();
    let output: Output = Command::new(exe)
        .env("IP_FILTER_SUBPROCESS", "1")
        .arg("--exact")
        .arg(exact_name)
        .arg("--nocapture")
        .output()
        .unwrap();
    let stdout: &str = from_utf8(&output.stdout).unwrap_or("");
    let stderr: &str = from_utf8(&output.stderr).unwrap_or("");
    assert!(
        output.status.success(),
        "subprocess {exact_name} failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "subprocess {exact_name} did not run 1 test: stdout={stdout}"
    );
}

#[test]
fn test_ip_filter_cidr_canonicalization_and_radix_lookup() {
    let mapped_v6: IpAddr = IpAddr::from_str("::ffff:10.20.30.40").unwrap();
    assert_eq!(
        ClientIp::canonicalize_ip(mapped_v6),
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
fn test_ip_filter_errors_ipnet_and_cidr_table_all_modes() {
    assert_eq!(IpFilterError::EmptyCidr.to_string(), ERR_EMPTY_CIDR);
    assert!(
        IpFilterError::InvalidIp("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        IpFilterError::InvalidPrefix("abc".to_owned())
            .to_string()
            .contains("abc")
    );
    assert!(
        IpFilterError::PrefixOutOfRange(33)
            .to_string()
            .contains("/33")
    );
    assert_eq!(
        IpNet::parse("not-an-ip/24"),
        Err(IpFilterError::InvalidIp("not-an-ip".to_owned()))
    );
    assert_eq!(
        IpNet::parse("10.0.0.1/abc"),
        Err(IpFilterError::InvalidPrefix("abc".to_owned()))
    );
    assert_eq!(
        IpNet::parse("2001:db8::1/xyz"),
        Err(IpFilterError::InvalidPrefix("xyz".to_owned()))
    );
    let host_v4_parsed: IpNet = IpNet::parse("10.0.0.1").unwrap();
    let from_str_net: IpNet = "10.0.0.0/8".parse::<IpNet>().unwrap();
    assert!(from_str_net.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(host_v4_parsed.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(!host_v4_parsed.contains(IpAddr::from_str("2001:db8::1").unwrap()));
    let v6_net: IpNet = IpNet::parse("2001:db8::/32").unwrap();
    assert!(v6_net.contains(IpAddr::from_str("2001:db8::1").unwrap()));
    assert!(!v6_net.contains(IpAddr::from_str("2001:db9::1").unwrap()));
    assert!(!v6_net.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    let v6_short_mapped: IpNet = IpNet::parse("::ffff:10.0.0.0/64").unwrap();
    assert!(matches!(v6_short_mapped, IpNet::V6 { .. }));
    let host_v4: IpNet = IpNet::from_host(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let host_mapped: IpNet = IpNet::from_host(IpAddr::from_str("::ffff:192.0.2.1").unwrap());
    let host_v6: IpNet = IpNet::from_host(IpAddr::from_str("2001:db8::5").unwrap());
    assert_eq!(host_v4, host_mapped);
    assert!(host_v6.contains(IpAddr::from_str("2001:db8::5").unwrap()));
    let empty_table: CidrTable = CidrTable::default();
    assert!(empty_table.is_empty());
    assert!(!empty_table.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    let v6_only_table: CidrTable = CidrTable::from_nets(&[IpNet::parse("2001:db8::/32").unwrap()]);
    assert!(!v6_only_table.contains_v4(Ipv4Addr::new(10, 0, 0, 1)));
    let v4_only_table: CidrTable = CidrTable::from_nets(&[IpNet::parse("10.0.0.0/8").unwrap()]);
    assert!(!v4_only_table.contains_v6(Ipv6Addr::from_str("2001:db8::1").unwrap()));
    let any_table: CidrTable = CidrTable::from_nets(&[
        IpNet::parse("0.0.0.0/0").unwrap(),
        IpNet::parse("10.0.0.0/8").unwrap(),
        IpNet::parse("::/0").unwrap(),
        IpNet::parse("2001:db8::/32").unwrap(),
    ]);
    assert!(any_table.contains_v4(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(any_table.contains_v6(Ipv6Addr::from_str("fe80::1").unwrap()));
    let merged_any_table: CidrTable = CidrTable::from_nets(&[
        IpNet::parse("0.0.0.0/1").unwrap(),
        IpNet::parse("128.0.0.0/1").unwrap(),
        IpNet::parse("::/1").unwrap(),
        IpNet::parse("8000::/1").unwrap(),
    ]);
    assert!(merged_any_table.contains_v4(Ipv4Addr::new(1, 2, 3, 4)));
    assert!(merged_any_table.contains_v6(Ipv6Addr::from_str("ffff::1").unwrap()));
    let zero_start_single: CidrTable = CidrTable::from_nets(&[
        IpNet::parse("0.0.0.0/8").unwrap(),
        IpNet::parse("::/8").unwrap(),
    ]);
    assert!(zero_start_single.contains_v4(Ipv4Addr::new(0, 1, 2, 3)));
    assert!(!zero_start_single.contains_v4(Ipv4Addr::new(1, 0, 0, 1)));
    assert!(zero_start_single.contains_v6(Ipv6Addr::from_str("::1").unwrap()));
    assert!(!zero_start_single.contains_v6(Ipv6Addr::from_str("0200::1").unwrap()));
    let v6_inline: CidrTable = CidrTable::from_nets(&[
        IpNet::parse("2001:db8:2::/48").unwrap(),
        IpNet::parse("2001:db8:4::/48").unwrap(),
    ]);
    assert!(!v6_inline.contains_v6(Ipv6Addr::from_str("2001:db8:1::1").unwrap()));
    assert!(v6_inline.contains_v6(Ipv6Addr::from_str("2001:db8:2::5").unwrap()));
    assert!(v6_inline.contains_v6(Ipv6Addr::from_str("2001:db8:4::5").unwrap()));
    assert!(!v6_inline.contains_v6(Ipv6Addr::from_str("2001:db8:9::1").unwrap()));
    let radix_table: CidrTable = CidrTable::from_nets(&[
        IpNet::parse("10.0.0.0/8").unwrap(),
        IpNet::parse("20.0.0.0/16").unwrap(),
        IpNet::parse("21.1.0.0/16").unwrap(),
        IpNet::parse("21.3.0.0/16").unwrap(),
        IpNet::parse("30.0.0.0/24").unwrap(),
        IpNet::parse("30.0.1.0/24").unwrap(),
        IpNet::parse("30.0.0.0/16").unwrap(),
        IpNet::parse("30.0.2.0/24").unwrap(),
        IpNet::parse("40.1.0.0/24").unwrap(),
        IpNet::parse("40.3.0.0/24").unwrap(),
        IpNet::parse("40.5.0.0/24").unwrap(),
        IpNet::parse("40.7.0.0/24").unwrap(),
        IpNet::parse("40.9.0.0/24").unwrap(),
        IpNet::parse("2000::/8").unwrap(),
        IpNet::parse("2100::/16").unwrap(),
        IpNet::parse("2200:1::/32").unwrap(),
        IpNet::parse("2200:3::/32").unwrap(),
        IpNet::parse("2300:0:0::/48").unwrap(),
        IpNet::parse("2300:0:1::/48").unwrap(),
        IpNet::parse("2300::/32").unwrap(),
        IpNet::parse("2300:0:2::/48").unwrap(),
        IpNet::parse("2400:1::/32").unwrap(),
        IpNet::parse("2400:3::/32").unwrap(),
        IpNet::parse("2400:5::/32").unwrap(),
        IpNet::parse("2400:7::/32").unwrap(),
        IpNet::parse("2400:9::/32").unwrap(),
    ]);
    assert!(radix_table.contains_v4(Ipv4Addr::new(10, 99, 88, 77)));
    assert!(!radix_table.contains_v4(Ipv4Addr::new(99, 0, 0, 1)));
    assert!(!radix_table.contains_v4(Ipv4Addr::new(21, 0, 0, 1)));
    assert!(radix_table.contains_v4(Ipv4Addr::new(21, 1, 5, 1)));
    assert!(!radix_table.contains_v4(Ipv4Addr::new(21, 9, 0, 1)));
    assert!(!radix_table.contains_v4(Ipv4Addr::new(40, 0, 0, 1)));
    assert!(radix_table.contains_v4(Ipv4Addr::new(40, 5, 0, 1)));
    assert!(!radix_table.contains_v4(Ipv4Addr::new(40, 6, 0, 1)));
    assert!(radix_table.contains_v6(Ipv6Addr::from_str("2001::1").unwrap()));
    assert!(!radix_table.contains_v6(Ipv6Addr::from_str("2500::1").unwrap()));
    assert!(!radix_table.contains_v6(Ipv6Addr::from_str("2200::1").unwrap()));
    assert!(radix_table.contains_v6(Ipv6Addr::from_str("2200:1::1").unwrap()));
    assert!(!radix_table.contains_v6(Ipv6Addr::from_str("2200:9::1").unwrap()));
    assert!(!radix_table.contains_v6(Ipv6Addr::from_str("2400::1").unwrap()));
    assert!(radix_table.contains_v6(Ipv6Addr::from_str("2400:5::1").unwrap()));
    assert!(!radix_table.contains_v6(Ipv6Addr::from_str("2400:6::1").unwrap()));
}

#[test]
fn test_ip_filter_parsing_peeling_and_path_matching() {
    assert_eq!(trim_ascii_bytes(b""), b"");
    assert_eq!(trim_ascii_bytes(b"   "), b"");
    assert_eq!(trim_ascii_bytes(b"  1.2.3.4  "), b"1.2.3.4");
    assert!(parse_ipv4_or_port_fast(b"1.1.1").is_none());
    assert!(parse_ipv4_or_port_fast(b"123.123.123.123:655350").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.2.30.").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.a.3.4").is_none());
    assert_eq!(
        parse_ipv4_or_port_fast(b"1.2.3.0"),
        Some(Ipv4Addr::new(1, 2, 3, 0))
    );
    assert_eq!(
        parse_ipv4_or_port_fast(b"0.2.3.4"),
        Some(Ipv4Addr::new(0, 2, 3, 4))
    );
    assert!(parse_ipv4_or_port_fast(b"01.2.3.4").is_none());
    assert!(parse_ipv4_or_port_fast(b"1234.2.3.4").is_none());
    assert!(parse_ipv4_or_port_fast(b"256.2.3.4").is_none());
    assert!(parse_ipv4_or_port_fast(b"123.123").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.2-3.4").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.2.3.4x").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.2.3.4:").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.2.3.4:80a").is_none());
    assert!(parse_ipv4_or_port_fast(b"1.2.3.4:70000").is_none());
    assert_eq!(
        parse_ipv4_or_port_fast(b"1.2.3.4:8080"),
        Some(Ipv4Addr::new(1, 2, 3, 4))
    );
    assert!(parse_forwarded_ip_token("").is_none());
    assert!(parse_forwarded_ip_token("\"").is_none());
    assert_eq!(
        parse_forwarded_ip_token("1.2.3.4\""),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    assert_eq!(
        parse_forwarded_ip_token("\" 1.2.3.4 \""),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    assert!(parse_forwarded_ip_token("_obfuscated").is_none());
    assert!(parse_forwarded_ip_token("UNKNOWN").is_none());
    assert!(parse_forwarded_ip_token("notgood").is_none());
    assert_eq!(
        parse_forwarded_ip_token("[2001:db8::1]"),
        Some(IpAddr::from_str("2001:db8::1").unwrap())
    );
    assert!(parse_forwarded_ip_token("[2001:db8::1").is_none());
    assert!(parse_forwarded_ip_token("[invalid]").is_none());
    assert_eq!(
        parse_forwarded_ip_token("2001:db8::1"),
        Some(IpAddr::from_str("2001:db8::1").unwrap())
    );
    assert_eq!(
        parse_forwarded_ip_token("1.2.3.4:00000000000000080"),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    assert!(parse_forwarded_ip_token("not-an-ip").is_none());
    assert_eq!(
        parse_rfc7239_element_for("   ; a=1; for=; far=123; foo=123; form=123;  FOR=1.2.3.4  "),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    assert!(parse_rfc7239_element_for("proto=https; host=example.com").is_none());
    let trusted: CidrTable = CidrTable::from_nets(&[IpNet::parse("10.0.0.0/8").unwrap()]);
    assert_eq!(
        peel_xff_right_to_left(
            &VecDeque::from(["203.0.113.1, , 10.0.0.1".to_owned()]),
            &trusted,
            4
        ),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
    );
    assert_eq!(
        peel_xff_right_to_left(
            &VecDeque::from(["203.0.113.1, bogus, 10.0.0.1".to_owned()]),
            &trusted,
            4
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    assert_eq!(
        peel_xff_right_to_left(
            &VecDeque::from(["203.0.113.1, 10.0.0.2, 10.0.0.1".to_owned()]),
            &trusted,
            1
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    assert_eq!(
        peel_xff_right_to_left(
            &VecDeque::from(["10.0.0.2, 10.0.0.1".to_owned()]),
            &trusted,
            4
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    assert_eq!(
        peel_forwarded_right_to_left(
            &VecDeque::from(["for=203.0.113.1, , for=10.0.0.1".to_owned()]),
            &trusted,
            4
        ),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
    );
    assert_eq!(
        peel_forwarded_right_to_left(
            &VecDeque::from(["for=203.0.113.1, proto=https, for=10.0.0.1".to_owned()]),
            &trusted,
            4
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    assert_eq!(
        peel_forwarded_right_to_left(
            &VecDeque::from(["for=203.0.113.1, for=10.0.0.2, for=10.0.0.1".to_owned()]),
            &trusted,
            1
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    assert_eq!(
        peel_forwarded_right_to_left(
            &VecDeque::from(["for=10.0.0.2, for=10.0.0.1".to_owned()]),
            &trusted,
            4
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix(" /public/ "), "/public");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("a", "a"));
    assert!(!path_matches_prefix("b", "a"));
    assert!(!path_matches_prefix("/pub", "/public"));
    assert!(path_matches_prefix("/public", "/public"));
    assert!(path_matches_prefix("/public/a", "/public"));
    assert!(!path_matches_prefix("/public2", "/public"));
    assert!(!path_matches_prefix("/publix", "/public"));
    assert!(!path_matches_prefix("/xublic", "/public"));
}

#[test]
fn test_ip_filter_config_compile_resolve_allow_and_context_helpers() {
    let cfg_no_exempt: IpFilterConfig = IpFilterConfig::default()
        .with_max_trusted_hops(0)
        .with_trust_forwarded_header(false)
        .with_trust_x_real_ip(false);
    assert_eq!(cfg_no_exempt.get_max_trusted_hops(), 1usize);
    assert!(!cfg_no_exempt.get_trust_forwarded_header());
    assert!(!cfg_no_exempt.get_trust_x_real_ip());
    let compiled_no_exempt: CompiledIpFilter = CompiledIpFilter::compile(cfg_no_exempt.clone());
    assert_eq!(compiled_no_exempt.get_config(), &cfg_no_exempt);
    assert!(!compiled_no_exempt.is_path_exempt("/healthz"));
    assert!(compiled_no_exempt.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(compiled_no_exempt.is_ip_allowed(IpAddr::from_str("2001:db8::1").unwrap()));
    let empty_headers: RequestHeaders = RequestHeaders::default();
    let direct_resolved: ClientIp = compiled_no_exempt
        .resolve_client_ip(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            &empty_headers,
        )
        .unwrap();
    assert!(!direct_resolved.get_via_proxy());
    let prefix_only_compiled: CompiledIpFilter =
        CompiledIpFilter::compile(IpFilterConfig::default().with_exempt_prefixes(["", "/pub"]));
    assert!(prefix_only_compiled.is_path_exempt("/pub/1"));
    assert!(!prefix_only_compiled.is_path_exempt("/other"));
    let set_compiled: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default()
            .with_exempt_paths(["/a", "/b", "/c", "/d", "/e"])
            .with_allowlist(["198.51.100.0/24", "2001:db8::/32"])
            .unwrap()
            .with_denylist(["198.51.100.99/32", "2001:db8::99/128"])
            .unwrap(),
    );
    assert!(set_compiled.is_path_exempt("/c"));
    assert!(!set_compiled.is_path_exempt("/z"));
    assert!(set_compiled.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    assert!(!set_compiled.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))));
    assert!(!set_compiled.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
    assert!(set_compiled.is_ip_allowed(IpAddr::from_str("2001:db8::1").unwrap()));
    assert!(!set_compiled.is_ip_allowed(IpAddr::from_str("2001:db8::99").unwrap()));
    assert!(!set_compiled.is_ip_allowed(IpAddr::from_str("2001:db9::1").unwrap()));
    let trusted_cfg_all: IpFilterConfig = IpFilterConfig::default()
        .with_trusted_proxies(["10.0.0.0/8"])
        .unwrap();
    let trusted_all: CompiledIpFilter = CompiledIpFilter::compile(trusted_cfg_all);
    let proxy_peer: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(
        trusted_all
            .resolve_client_ip(None, &empty_headers)
            .is_none()
    );
    let no_hdr_resolved: ClientIp = trusted_all
        .resolve_client_ip(proxy_peer, &empty_headers)
        .unwrap();
    assert!(!no_hdr_resolved.get_via_proxy());
    let mut xff_bad_fwd_bad_real_ok: RequestHeaders = RequestHeaders::default();
    xff_bad_fwd_bad_real_ok.insert(
        X_FORWARDED_FOR.to_owned(),
        VecDeque::from(["bogus".to_owned()]),
    );
    xff_bad_fwd_bad_real_ok.insert(
        FORWARDED.to_owned(),
        VecDeque::from(["proto=https".to_owned()]),
    );
    xff_bad_fwd_bad_real_ok.insert(
        X_REAL_IP.to_owned(),
        VecDeque::from(["198.51.100.77".to_owned()]),
    );
    let real_resolved: ClientIp = trusted_all
        .resolve_client_ip(proxy_peer, &xff_bad_fwd_bad_real_ok)
        .unwrap();
    assert_eq!(
        real_resolved.get_ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
    );
    assert!(real_resolved.get_via_proxy());
    let mut empty_real_hdr: RequestHeaders = RequestHeaders::default();
    empty_real_hdr.insert(X_REAL_IP.to_owned(), VecDeque::new());
    let fallback_empty_real: ClientIp = trusted_all
        .resolve_client_ip(proxy_peer, &empty_real_hdr)
        .unwrap();
    assert!(!fallback_empty_real.get_via_proxy());
    let mut bad_real_hdr: RequestHeaders = RequestHeaders::default();
    bad_real_hdr.insert(
        X_REAL_IP.to_owned(),
        VecDeque::from(["not-an-ip".to_owned()]),
    );
    let fallback_bad_real: ClientIp = trusted_all
        .resolve_client_ip(proxy_peer, &bad_real_hdr)
        .unwrap();
    assert!(!fallback_bad_real.get_via_proxy());
    let trusted_disabled: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .unwrap()
            .with_trust_forwarded_header(false)
            .with_trust_x_real_ip(false),
    );
    let fallback_disabled: ClientIp = trusted_disabled
        .resolve_client_ip(proxy_peer, &xff_bad_fwd_bad_real_ok)
        .unwrap();
    assert!(!fallback_disabled.get_via_proxy());
    let mut ctx: Context = Context::default();
    assert!(!CompiledIpFilter::take_rejected(&mut ctx));
    let c1: ClientIp = ClientIp {
        ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        peer_ip: None,
        via_proxy: false,
    };
    let c2: ClientIp = ClientIp {
        ip: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
        peer_ip: None,
        via_proxy: true,
    };
    CompiledIpFilter::put_client_ip(&mut ctx, c1);
    assert!(!CompiledIpFilter::take_rejected(&mut ctx));
    CompiledIpFilter::put_client_ip(&mut ctx, c2);
    let held: Option<ArcAnySendSync> = ctx.get_attributes().get(ATTR_CLIENT_IP_MAP_KEY).cloned();
    assert!(held.is_some());
    CompiledIpFilter::put_client_ip(&mut ctx, c1);
    drop(held);
    ctx.get_mut_attributes()
        .insert(ATTR_CLIENT_IP_MAP_KEY.to_owned(), Arc::new(99u32));
    CompiledIpFilter::put_client_ip(&mut ctx, c2);
    assert_eq!(ClientIp::from_context(&ctx), Some(c2));
    let mut none_allow_ctx: Context = Context::default();
    let d_allow: IpFilterDecision = compiled_no_exempt.evaluate(None, &mut none_allow_ctx);
    assert_eq!(d_allow.get_action(), IpFilterAction::Allow);
    let mut none_deny_ctx: Context = Context::default();
    let d_deny: IpFilterDecision = set_compiled.evaluate(None, &mut none_deny_ctx);
    assert_eq!(d_deny.get_action(), IpFilterAction::Deny);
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
    let mut uninit_stream: Stream =
        Stream::from_transport(NoPeerTransport, RequestConfig::default(), false);
    let mut uninit_ctx: Context = Context::default();
    assert_eq!(
        IpFilterHook::new(&mut uninit_stream, &mut uninit_ctx)
            .await
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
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
    let mut no_peer_stream: Stream =
        Stream::from_transport(NoPeerTransport, RequestConfig::default(), false);
    let mut no_peer_ctx: Context = Context::default();
    no_peer_ctx.get_mut_request().set_path("/echo".to_owned());
    assert_eq!(
        IpFilterHook::try_handle_sync(&mut no_peer_stream, &mut no_peer_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        IpFilterHook::new(&mut no_peer_stream, &mut no_peer_ctx)
            .await
            .handle(&mut no_peer_stream, &mut no_peer_ctx)
            .await,
        Status::Continue
    );
    let (mut tcp_stream, _tcp_client): (Stream, TcpStream) = make_stream_pair().await;
    let mut allow_ctx: Context = Context::default();
    allow_ctx.get_mut_request().set_path("/echo".to_owned());
    assert_eq!(
        IpFilterHook::new(&mut tcp_stream, &mut allow_ctx)
            .await
            .handle(&mut tcp_stream, &mut allow_ctx)
            .await,
        Status::Continue
    );
    let mut exempt_direct_ctx: Context = Context::default();
    exempt_direct_ctx
        .get_mut_request()
        .set_path("/healthz".to_owned())
        .get_mut_headers()
        .insert(
            X_FORWARDED_FOR.to_owned(),
            VecDeque::from(["198.51.100.66".to_owned()]),
        );
    assert_eq!(
        IpFilterHook::new(&mut tcp_stream, &mut exempt_direct_ctx)
            .await
            .handle(&mut tcp_stream, &mut exempt_direct_ctx)
            .await,
        Status::Continue
    );
    let mut deny_direct_ctx: Context = Context::default();
    deny_direct_ctx
        .get_mut_request()
        .set_path("/echo".to_owned())
        .get_mut_headers()
        .insert(
            X_FORWARDED_FOR.to_owned(),
            VecDeque::from(["198.51.100.66".to_owned()]),
        );
    assert_eq!(
        IpFilterHook::new(&mut tcp_stream, &mut deny_direct_ctx)
            .await
            .handle(&mut tcp_stream, &mut deny_direct_ctx)
            .await,
        Status::Reject
    );
    run_subprocess_test("tests::ip_filter::r#fn::subprocess_allowlist_no_exemptions");
    Ok(())
}

#[tokio::test]
async fn subprocess_allowlist_no_exemptions() {
    if env::var("IP_FILTER_SUBPROCESS").ok().as_deref() != Some("1") {
        return;
    }
    let cfg: IpFilterConfig = IpFilterConfig::default()
        .with_allowlist(["203.0.113.0/24"])
        .unwrap();
    let _: &IpFilterPlugin = IpFilterPlugin::init(cfg);
    let mut stream: Stream =
        Stream::from_transport(NoPeerTransport, RequestConfig::default(), false);
    let mut ctx_sync: Context = Context::default();
    ctx_sync.get_mut_request().set_path("/api".to_owned());
    assert_eq!(
        IpFilterHook::try_handle_sync(&mut stream, &mut ctx_sync),
        None
    );
    let mut ctx_direct: Context = Context::default();
    ctx_direct.get_mut_request().set_path("/api".to_owned());
    assert_eq!(
        IpFilterHook::new(&mut stream, &mut ctx_direct)
            .await
            .handle(&mut stream, &mut ctx_direct)
            .await,
        Status::Reject
    );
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

#[test]
fn test_ip_filter_wave10_slot_reuse_and_large_attrs() {
    let mut ctx: Context = Context::default();
    ctx.set_attribute("k1", "1".to_owned());
    ctx.set_attribute("k2", "2".to_owned());
    ctx.set_attribute("k3", "3".to_owned());
    let cip: ClientIp = ClientIp {
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        peer_ip: None,
        via_proxy: false,
    };
    CompiledIpFilter::put_client_ip(&mut ctx, cip);
    CompiledIpFilter::put_client_ip(&mut ctx, cip);
    assert_eq!(ClientIp::from_context(&ctx), Some(cip));
    CompiledIpFilter::mark_rejected(&mut ctx);
    CompiledIpFilter::mark_rejected(&mut ctx);
    assert!(CompiledIpFilter::take_rejected(&mut ctx));

    let mut large_ctx: Context = Context::default();
    assert!(find_attr_ref(large_ctx.get_attributes(), "missing").is_none());
    assert!(find_attr_slot_mut(large_ctx.get_mut_attributes(), "missing").is_none());
    large_ctx.set_attribute("only_small", "v".to_owned());
    assert!(find_attr_ref(large_ctx.get_attributes(), "missing").is_none());
    for idx in 0..20usize {
        large_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
    }
    assert!(find_attr_ref(large_ctx.get_attributes(), "missing").is_none());
    assert!(find_attr_slot_mut(large_ctx.get_mut_attributes(), "missing").is_none());
    CompiledIpFilter::put_client_ip(&mut large_ctx, cip);
    CompiledIpFilter::put_client_ip(&mut large_ctx, cip);
    assert_eq!(ClientIp::from_context(&large_ctx), Some(cip));

    let root_exempt: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default()
            .with_exempt_paths(["/", "/healthz"])
            .with_exempt_prefixes(["/"]),
    );
    assert!(root_exempt.is_path_exempt("/"));
    assert!(root_exempt.is_path_exempt("/healthz"));
    assert!(root_exempt.is_path_exempt("/anything"));

    let scoped_exempt: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default()
            .with_exempt_paths(["/healthz"])
            .with_exempt_prefixes(["/metrics"]),
    );
    assert!(!scoped_exempt.is_path_exempt("/"));
    assert!(!scoped_exempt.is_path_exempt("/xhealth"));
    assert!(!scoped_exempt.is_path_exempt("/h_other"));
    assert!(!scoped_exempt.is_path_exempt("/other"));
    assert!(!scoped_exempt.is_path_exempt("/meta"));
    assert!(!scoped_exempt.is_path_exempt("/metrics_other"));
    assert!(scoped_exempt.is_path_exempt("/metrics/cpu"));

    let many_exempts: Vec<String> = (0..10usize)
        .map(|idx: usize| format!("/exempt-{idx}"))
        .collect();
    let set_exempt: CompiledIpFilter =
        CompiledIpFilter::compile(IpFilterConfig::default().with_exempt_paths(many_exempts));
    assert!(set_exempt.is_path_exempt("/exempt-0"));
    assert!(!set_exempt.is_path_exempt("/exempt-x"));

    assert_eq!(
        parse_ipv4_or_port_fast(b"1.2.3.4"),
        Some(Ipv4Addr::new(1, 2, 3, 4))
    );
    assert_eq!(parse_ipv4_or_port_fast(b"100x200"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"100.200"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.100"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"100.200x"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2x3.4"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3x4"), None);
    assert_eq!(
        parse_ipv4_or_port_fast(b"1.2.3.4:8080"),
        Some(Ipv4Addr::new(1, 2, 3, 4))
    );
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4:"), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4x80"), None);
    assert_eq!(parse_forwarded_ip_bytes(b"\xff\xfe"), None);
    assert_eq!(
        parse_forwarded_ip_bytes(b"2001:db8::1"),
        Some(IpAddr::from_str("2001:db8::1").unwrap())
    );

    let mut empty_hdrs_chk: RequestHeaders = RequestHeaders::default();
    assert!(find_header_values(&empty_hdrs_chk, "x-a").is_none());
    empty_hdrs_chk.insert("x-a".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(find_header_values(&empty_hdrs_chk, "x-a").is_some());
    assert!(find_header_values(&empty_hdrs_chk, "x-b").is_none());

    let mut large_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        large_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert!(find_header_values(&large_hdrs, "x-h-3").is_some());
    assert!(find_header_values(&large_hdrs, "x-missing").is_none());
    let large_trusted_on: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .unwrap(),
    );
    let large_trusted_off: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .unwrap()
            .with_trust_forwarded_header(false)
            .with_trust_x_real_ip(false),
    );
    large_hdrs.insert(
        X_REAL_IP.to_owned(),
        VecDeque::from(["203.0.113.55".to_owned()]),
    );
    let proxy_peer_lg: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(
        large_trusted_on
            .resolve_client_ip(proxy_peer_lg, &large_hdrs)
            .unwrap()
            .get_ip(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))
    );
    assert_eq!(
        large_trusted_off
            .resolve_client_ip(proxy_peer_lg, &large_hdrs)
            .unwrap()
            .get_ip(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    );

    let trusted: CidrTable = CidrTable::from_nets(&[IpNet::parse("10.0.0.0/8").unwrap()]);
    let xff_ws: VecDeque<String> = VecDeque::from(["  203.0.113.5  , ,  10.0.0.1  ".to_owned()]);
    assert_eq!(
        peel_xff_right_to_left(&xff_ws, &trusted, 4),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
    );
    let xff_multi: VecDeque<String> =
        VecDeque::from(["203.0.113.9".to_owned(), "10.0.0.2".to_owned()]);
    assert_eq!(
        peel_xff_right_to_left(&xff_multi, &trusted, 4),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
    );
    let xff_single_v4: VecDeque<String> = VecDeque::from(["203.0.113.8".to_owned()]);
    assert_eq!(
        peel_xff_right_to_left(&xff_single_v4, &trusted, 4),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)))
    );
    let xff_single_bad: VecDeque<String> = VecDeque::from(["123.abc.def".to_owned()]);
    assert_eq!(peel_xff_right_to_left(&xff_single_bad, &trusted, 4), None);
    let xff_single_v6: VecDeque<String> = VecDeque::from(["2001:db8::1".to_owned()]);
    assert_eq!(
        peel_xff_right_to_left(&xff_single_v6, &trusted, 4),
        Some(IpAddr::from_str("2001:db8::1").unwrap())
    );
    let xff_single_short: VecDeque<String> = VecDeque::from(["::1".to_owned()]);
    assert_eq!(
        peel_xff_right_to_left(&xff_single_short, &trusted, 4),
        Some(IpAddr::from_str("::1").unwrap())
    );
    let xff_single_nondigit: VecDeque<String> = VecDeque::from(["fe80::1".to_owned()]);
    assert_eq!(
        peel_xff_right_to_left(&xff_single_nondigit, &trusted, 4),
        Some(IpAddr::from_str("fe80::1").unwrap())
    );

    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef,tail", b','),
        Some(32)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );
    assert_eq!(find_byte_simd(b"short,x", b','), Some(5));
    assert_eq!(find_byte_simd(b"short", b','), None);
    assert_eq!(
        rfind_byte_simd(b"head,0123456789abcdef0123456789abcdef", b','),
        Some(4)
    );
    assert_eq!(
        rfind_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );
    assert_eq!(rfind_byte_simd(b"a,b,c", b','), Some(3));
    assert_eq!(rfind_byte_simd(b"abc", b','), None);
    assert_eq!(parse_ipv4_or_port_fast(b"1.2.3.4:999999"), None);

    assert!(
        IpFilterConfig::default()
            .with_allowlist(["bad-cidr"])
            .is_err()
    );
    assert!(
        IpFilterConfig::default()
            .with_denylist(["bad-cidr"])
            .is_err()
    );
    assert!(
        IpFilterConfig::default()
            .with_trusted_proxies(["bad-cidr"])
            .is_err()
    );

    let mut many_exempts: Vec<String> = vec![
        "/".to_owned(),
        "x".to_owned(),
        "/longer".to_owned(),
        "/a".to_owned(),
    ];
    for i in 0..10usize {
        many_exempts.push(format!("/ex/{i}"));
    }
    let cfg_ex: IpFilterConfig = IpFilterConfig::default()
        .with_exempt_paths(many_exempts)
        .with_exempt_prefixes(["/p", "/pub"]);
    let compiled_ex: CompiledIpFilter = CompiledIpFilter::compile(cfg_ex);
    assert!(compiled_ex.is_path_exempt("/"));
    assert!(!compiled_ex.is_path_exempt("x"));
    assert!(compiled_ex.is_path_exempt("/a"));
    assert!(compiled_ex.is_path_exempt("/ex/4"));
    assert!(!compiled_ex.is_path_exempt("/ex/x"));
    assert!(!compiled_ex.is_path_exempt("/ex/99"));
    assert!(compiled_ex.is_path_exempt("/p/1"));
    assert!(!compiled_ex.is_path_exempt("/z/1"));

    let compiled_small_ex: CompiledIpFilter = CompiledIpFilter::compile(
        IpFilterConfig::default().with_exempt_paths(["/ex/0", "/ex/long"]),
    );
    assert!(compiled_small_ex.is_path_exempt("/ex/0"));
    assert!(!compiled_small_ex.is_path_exempt("/ex/x"));

    let compiled_root_pfx: CompiledIpFilter =
        CompiledIpFilter::compile(IpFilterConfig::default().with_exempt_prefixes(["/"]));
    assert!(compiled_root_pfx.is_path_exempt("/anything"));

    let mut ctx_rej: Context = Context::default();
    assert!(!CompiledIpFilter::take_rejected(&mut ctx_rej));
    CompiledIpFilter::mark_rejected(&mut ctx_rej);
    let cloned_rej: ArcAnySendSync = ctx_rej
        .get_attributes()
        .get(ATTR_IP_FILTER_REJECT_MAP_KEY)
        .unwrap()
        .clone();
    assert!(!CompiledIpFilter::take_rejected(&mut ctx_rej));
    CompiledIpFilter::mark_rejected(&mut ctx_rej);
    drop(cloned_rej);
    assert!(CompiledIpFilter::take_rejected(&mut ctx_rej));
    assert!(!CompiledIpFilter::take_rejected(&mut ctx_rej));
    let _: Option<ArcAnySendSync> = ctx_rej
        .get_mut_attributes()
        .insert(ATTR_IP_FILTER_REJECT_MAP_KEY.to_owned(), Arc::new(9u32));
    assert!(!CompiledIpFilter::take_rejected(&mut ctx_rej));
    CompiledIpFilter::mark_rejected(&mut ctx_rej);
    assert!(CompiledIpFilter::take_rejected(&mut ctx_rej));
}
