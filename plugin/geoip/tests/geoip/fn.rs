use super::*;

#[derive(Debug)]
struct NoPeerTransport;

impl AsyncRead for NoPeerTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NoPeerTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for NoPeerTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::other("no peer"))
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Err(io::Error::other("no local"))
    }
}

fn make_no_peer_stream() -> Stream {
    Stream::from_transport(NoPeerTransport, RequestConfig::default(), false)
}

fn make_runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let client_task: JoinHandle<io::Result<TcpStream>> = spawn(TcpStream::connect(addr));
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.expect("accept");
    let client_tcp: TcpStream = client_task.await.expect("join").expect("connect");
    let stream: Stream = Stream::from_transport(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

#[test]
fn test_geoip_error_display_and_std_error() {
    let errors: [GeoIpError; 8] = [
        GeoIpError::InvalidCidr("bad".to_owned()),
        GeoIpError::InvalidCountryCode("U1".to_owned()),
        GeoIpError::InvalidContinentCode("ZZ".to_owned()),
        GeoIpError::InvalidPath("no-slash".to_owned()),
        GeoIpError::InvalidHeaderName("bad name".to_owned()),
        GeoIpError::InvalidHeaderValue("bad\r\nval".to_owned()),
        GeoIpError::TooManyRecords(70000),
        GeoIpError::AlreadyInitialized,
    ];
    for err in errors {
        let rendered: String = err.to_string();
        assert!(!rendered.is_empty());
        let _: &dyn Error = &err;
    }
}

#[test]
fn test_geo_cidr_parsing_constructors_contains_and_display() {
    let c4: GeoCidr = GeoCidr::parse("203.0.113.99/24").expect("v4");
    assert_eq!(c4.to_string(), "203.0.113.0/24");
    assert!(c4.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
    assert!(c4.contains(IpAddr::V6(
        Ipv6Addr::from_str("::ffff:203.0.113.42").expect("mapped")
    )));
    assert!(!c4.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 114, 1))));
    assert!(!c4.contains(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").expect("v6"))));
    let c4_bare: GeoCidr = GeoCidr::from_str("198.51.100.7").expect("bare v4");
    assert_eq!(c4_bare.to_string(), "198.51.100.7/32");
    let c4_zero: GeoCidr = GeoCidr::v4(Ipv4Addr::new(10, 0, 0, 1), 0).expect("v4 /0");
    assert!(c4_zero.contains(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    assert!(GeoCidr::v4(Ipv4Addr::LOCALHOST, 33).is_err());
    let c6: GeoCidr = GeoCidr::parse("2001:db8:abcd::1/32").expect("v6");
    assert_eq!(c6.to_string(), "2001:db8::/32");
    assert!(c6.contains(IpAddr::V6(
        Ipv6Addr::from_str("2001:db8:ffff::1").expect("v6")
    )));
    assert!(!c6.contains(IpAddr::V6(Ipv6Addr::from_str("2001:db9::1").expect("v6"))));
    assert!(!c6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let c6_bare: GeoCidr = GeoCidr::parse("2001:db8::42").expect("bare v6");
    assert_eq!(c6_bare.to_string(), "2001:db8::42/128");
    let c6_mapped: GeoCidr = GeoCidr::parse("::ffff:192.0.2.55/120").expect("mapped cidr");
    assert_eq!(c6_mapped.to_string(), "192.0.2.0/24");
    let c6_mapped_bare: GeoCidr = GeoCidr::parse("::ffff:192.0.2.55").expect("mapped bare");
    assert_eq!(c6_mapped_bare.to_string(), "192.0.2.55/32");
    let c6_mapped_ctor: GeoCidr =
        GeoCidr::v6(Ipv6Addr::from_str("::ffff:192.0.2.9").expect("m"), 120).expect("ctor mapped");
    assert_eq!(c6_mapped_ctor.to_string(), "192.0.2.0/24");
    let c6_host_ctor: GeoCidr = GeoCidr::v6(Ipv6Addr::LOCALHOST, 128).expect("ctor host");
    assert_eq!(c6_host_ctor.to_string(), "::1/128");
    let c6_host_parse: GeoCidr = GeoCidr::parse("::1/128").expect("parse host");
    assert_eq!(c6_host_parse.to_string(), "::1/128");
    let c6_zero: GeoCidr = GeoCidr::v6(Ipv6Addr::LOCALHOST, 0).expect("v6 /0");
    assert!(c6_zero.contains(IpAddr::V6(Ipv6Addr::from_str("fe80::1").expect("fe80"))));
    assert!(GeoCidr::v6(Ipv6Addr::LOCALHOST, 129).is_err());
    assert!(GeoCidr::parse("203.0.113.0/33").is_err());
    assert!(GeoCidr::parse("203.0.113.0/abc").is_err());
    assert!(GeoCidr::parse("2001:db8::/129").is_err());
    assert!(GeoCidr::parse("not-an-ip/24").is_err());
    assert!(GeoCidr::parse("not-an-ip").is_err());
}

#[test]
fn test_country_bitset_continent_and_geo_record() {
    let mut set: CountryBitset = CountryBitset::new();
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
    assert!(!set.contains_bytes([0, 0]));
    assert!(!set.contains_bytes(*b"U1"));
    assert!(!set.contains_str("U1"));
    assert!(!set.insert_bytes(*b"12"));
    assert!(set.insert_str("us").is_ok());
    assert!(set.insert_str("DE").is_ok());
    assert!(set.insert_bytes(*b"jp"));
    assert!(!set.is_empty());
    assert_eq!(set.len(), 3);
    assert!(set.contains_str("US"));
    assert!(set.contains_str("de"));
    assert!(set.contains_bytes(*b"JP"));
    assert!(!set.contains_str("FR"));
    assert!(set.insert_str("USA").is_err());
    assert!(set.insert_str("1A").is_err());
    assert!(set.insert_str("A1").is_err());
    assert_eq!(continent_mask_for_code(*b"AF"), CONTINENT_MASK_AF);
    assert_eq!(continent_mask_for_code(*b"AN"), CONTINENT_MASK_AN);
    assert_eq!(continent_mask_for_code(*b"AS"), CONTINENT_MASK_AS);
    assert_eq!(continent_mask_for_code(*b"EU"), CONTINENT_MASK_EU);
    assert_eq!(continent_mask_for_code(*b"NA"), CONTINENT_MASK_NA);
    assert_eq!(continent_mask_for_code(*b"OC"), CONTINENT_MASK_OC);
    assert_eq!(continent_mask_for_code(*b"SA"), CONTINENT_MASK_SA);
    assert_eq!(continent_mask_for_code([0, 0]), CONTINENT_MASK_UNKNOWN);
    assert_eq!(continent_mask_for_code(*b"XX"), CONTINENT_MASK_NONE);
    assert!(parse_continent_code("eu").is_ok());
    assert!(parse_continent_code("E").is_err());
    assert!(parse_continent_code("XX").is_err());
    assert!(parse_continent_code("\0\0").is_err());
    let rec: GeoRecord = GeoRecord::new(*b"us", *b"na", 13335, GEO_FLAG_DATACENTER | GEO_FLAG_BOT);
    assert_eq!(rec.country_str(), Some("US"));
    assert_eq!(rec.continent_str(), Some("NA"));
    assert_eq!(rec.continent_mask(), CONTINENT_MASK_NA);
    assert!(rec.has_any_flag(GEO_FLAG_BOT));
    assert!(!rec.has_any_flag(GEO_FLAG_TOR));
    let empty_rec: GeoRecord = GeoRecord::default();
    assert_eq!(empty_rec.country_str(), None);
    assert_eq!(empty_rec.continent_str(), None);
    let bad_cont_rec: GeoRecord = GeoRecord::new(*b"US", *b"XX", 0, 0);
    assert_eq!(bad_cont_rec.continent_str(), None);
}

#[test]
fn test_simd_header_validation_ip_parser_and_stack_formatters() {
    assert!(is_valid_header_value_bytes(b"short\tval"));
    assert!(is_valid_header_value_bytes(
        b"203.0.113.10, 198.51.100.20, 10.0.0.1"
    ));
    assert!(!is_valid_header_value_bytes(b"short\r\nval"));
    assert!(!is_valid_header_value_bytes(
        b"203.0.113.10, 198.51.100.20\r\nInject: 1"
    ));
    assert!(!is_valid_header_value_bytes(b"0123456789abcdef\x7f"));
    assert!(!is_valid_header_value_bytes(
        b"\x0123456789abcdef0123456789"
    ));
    assert!(is_valid_header_name("X-Geo-Country"));
    assert!(is_valid_header_name("a!#$%&'*+-.^_`|~0"));
    assert!(!is_valid_header_name(""));
    assert!(!is_valid_header_name("Bad Header"));
    assert_eq!(fast_parse_ipv4(b"1.2.3.4"), Some(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(fast_parse_ipv4(b"1.2.3"), None);
    assert_eq!(fast_parse_ipv4(b"01.2.3.4"), None);
    assert_eq!(fast_parse_ipv4(b"256.2.3.4"), None);
    assert_eq!(fast_parse_ipv4(b"1.2.3.4.5"), None);
    assert_eq!(fast_parse_ipv4(b"1.2.3."), None);
    assert_eq!(fast_parse_ipv4(b"1.2.3.a"), None);
    assert_eq!(fast_parse_ipv4(b"1..3.45"), None);
    assert_eq!(fast_parse_ipv4(b"10.20.30."), None);
    assert_eq!(fast_parse_ipv4(b"100.200.3"), None);
    assert_eq!(fast_parse_ipv4(b"1234567890123456"), None);
    assert_eq!(fast_parse_ipv4(b"1234567"), None);
    assert_eq!(parse_forwarded_ip_token("notip:8080"), None);
    assert_eq!(
        parse_forwarded_ip_token(" \"203.0.113.5:8443\" "),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
    );
    assert_eq!(
        parse_forwarded_ip_token("\"[2001:db8::1]:443\""),
        Some(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").expect("v6")))
    );
    assert_eq!(
        parse_forwarded_ip_token("[::ffff:198.51.100.9]:443"),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
    );
    assert_eq!(
        parse_forwarded_ip_token("2001:db8::7"),
        Some(IpAddr::V6(Ipv6Addr::from_str("2001:db8::7").expect("v6")))
    );
    assert_eq!(parse_forwarded_ip_token("unknown"), None);
    assert_eq!(parse_forwarded_ip_token("_secret"), None);
    assert_eq!(parse_forwarded_ip_token(""), None);
    assert_eq!(parse_forwarded_ip_token("[2001:db8::1"), None);
    assert_eq!(parse_forwarded_ip_token("[bad]"), None);
    assert_eq!(parse_forwarded_ip_token("203.0.113.5:abc"), None);
    assert_eq!(parse_forwarded_ip_token("203.0.113.5:"), None);
    assert_eq!(parse_forwarded_ip_token("not-ip"), None);
    let mut asn_buf: [u8; 16] = [0; 16];
    assert_eq!(format_asn_stack(0, &mut asn_buf), "0");
    assert_eq!(format_asn_stack(13335, &mut asn_buf), "13335");
    let mut flag_buf: [u8; 32] = [0; 32];
    assert_eq!(format_flags_stack(0, &mut flag_buf), "");
    assert_eq!(
        format_flags_stack(GEO_FLAG_KNOWN_MASK, &mut flag_buf),
        "proxy,tor,datacenter,bot"
    );
    assert_eq!(method_bit(&Method::Get), METHOD_MASK_GET);
    assert_eq!(method_bit(&Method::Post), METHOD_MASK_POST);
    assert_eq!(method_bit(&Method::Put), METHOD_MASK_PUT);
    assert_eq!(method_bit(&Method::Delete), METHOD_MASK_DELETE);
    assert_eq!(method_bit(&Method::Patch), METHOD_MASK_PATCH);
    assert_eq!(method_bit(&Method::Head), METHOD_MASK_HEAD);
    assert_eq!(method_bit(&Method::Options), METHOD_MASK_OPTIONS);
    assert_eq!(method_bit(&Method::Connect), METHOD_MASK_CONNECT);
    assert_eq!(method_bit(&Method::Trace), METHOD_MASK_TRACE);
    assert_eq!(
        method_bit(&Method::Unknown("PURGE".to_owned())),
        METHOD_MASK_OTHER
    );
    assert_eq!(normalize_route_path("/").expect("root"), "/");
    assert_eq!(normalize_route_path("/api/v1/").expect("trim"), "/api/v1");
    assert!(normalize_route_path("api").is_err());
    assert!(normalize_route_path("/bad path").is_err());
    assert!(prefix_matches_path("/", "/anything"));
    assert!(prefix_matches_path("/api", "/api"));
    assert!(prefix_matches_path("/api", "/api/v1"));
    assert!(!prefix_matches_path("/api", "/apiv1"));
    assert!(!prefix_matches_path("/api/v1", "/api"));
}

#[test]
fn test_dir16_ipv4_and_csr_ipv6_longest_prefix_match_and_intervals() {
    let us: GeoRecord = GeoRecord::new(*b"US", *b"NA", 100, 0);
    let de: GeoRecord = GeoRecord::new(*b"DE", *b"EU", 200, GEO_FLAG_DATACENTER);
    let jp: GeoRecord = GeoRecord::new(*b"JP", *b"AS", 300, GEO_FLAG_TOR);
    let gb: GeoRecord = GeoRecord::new(*b"GB", *b"EU", 400, GEO_FLAG_PROXY);
    let cfg: GeoIpConfig = GeoIpConfig::default()
        .with_cidr_record("10.0.0.0/8", us)
        .expect("r1")
        .with_cidr_record("10.20.0.0/16", de)
        .expect("r2")
        .with_cidr_record("10.20.1.0/24", jp)
        .expect("r3")
        .with_cidr_record("10.20.1.128/25", gb)
        .expect("r4")
        .with_cidr_record("10.20.2.0/24", jp)
        .expect("r5")
        .with_cidr_record("10.20.3.0/24", jp)
        .expect("r6")
        .with_cidr_record("10.20.1.128/25", gb)
        .expect("r7")
        .with_cidr_record("198.51.100.0/24", us)
        .expect("r8")
        .with_entry(GeoCidrEntry::new(
            GeoCidr::parse("198.51.102.0/24").expect("r8b"),
            us,
        ))
        .with_cidr_record("2001:db8::/32", de)
        .expect("r9")
        .with_cidr_record("2001:db8:1::/48", jp)
        .expect("r10")
        .with_cidr_record("2001:db8:2::/48", jp)
        .expect("r11")
        .with_cidr_record("2002:db8:1::/48", jp)
        .expect("r11b")
        .with_cidr_record("2002:db8:3::/48", jp)
        .expect("r11c")
        .with_cidr_record("ff00::/8", gb)
        .expect("r12");
    let engine: GeoIpEngine = GeoIpEngine::compile(cfg).expect("compile");
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))),
        Some(us)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5))),
        Some(de)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 10))),
        Some(jp)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 200))),
        Some(gb)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 2, 1))),
        Some(jp)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 254))),
        Some(jp)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 9, 1))),
        Some(de)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        Some(us)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 99, 1))),
        None
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
        None
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        None
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(
            Ipv6Addr::from_str("::ffff:10.20.1.200").expect("m")
        )),
        Some(gb)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").expect("v6"))),
        Some(de)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2001:db8:1::1").expect("v6"))),
        Some(jp)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2001:db8:2::1").expect("v6"))),
        Some(jp)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2001:db9::1").expect("v6"))),
        None
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2001:db7::1").expect("v6"))),
        None
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2002:db8:2::1").expect("v6"))),
        None
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2002:db8:3::1").expect("v6"))),
        Some(jp)
    );
    assert_eq!(
        engine.lookup_ip(IpAddr::V6(
            Ipv6Addr::from_str("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").expect("max")
        )),
        Some(gb)
    );
    let empty_engine: GeoIpEngine = GeoIpEngine::compile(GeoIpConfig::default()).expect("empty");
    assert_eq!(
        empty_engine.lookup_ip(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").expect("v6"))),
        None
    );
    let merged_v4: Box<[(u32, u32)]> =
        merge_v4_intervals(vec![(10, 20), (15, 18), (21, 30), (50, 60)]);
    assert_eq!(&*merged_v4, &[(10, 30), (50, 60)]);
    let merged_v6: Box<[(u128, u128)]> =
        merge_v6_intervals(vec![(10, 20), (12, 15), (21, 30), (100, 200)]);
    assert_eq!(&*merged_v6, &[(10, 30), (100, 200)]);
    let proxies: TrustedProxyTable = compile_trusted_proxies(&[
        GeoCidr::parse("10.0.0.0/24").expect("p1"),
        GeoCidr::parse("2001:db8::/32").expect("p2"),
    ]);
    assert!(proxies.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
    assert!(!proxies.contains(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 5))));
    assert!(!proxies.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5))));
    assert!(proxies.contains(IpAddr::V6(Ipv6Addr::from_str("2001:db8::5").expect("v6"))));
    assert!(!proxies.contains(IpAddr::V6(Ipv6Addr::from_str("2000::5").expect("v6"))));
    assert!(!proxies.contains(IpAddr::V6(Ipv6Addr::from_str("2001:db9::5").expect("v6"))));
    let empty_proxies: TrustedProxyTable = compile_trusted_proxies(&[]);
    assert!(!empty_proxies.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!empty_proxies.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
}

#[test]
fn test_compile_validation_and_too_many_records() {
    let mut bad_hdr: GeoIpConfig = GeoIpConfig::default();
    bad_hdr.set_country_header("Bad Header".to_owned());
    assert!(matches!(
        GeoIpEngine::compile(bad_hdr),
        Err(GeoIpError::InvalidHeaderName(_))
    ));
    let mut bad_ct: GeoIpConfig = GeoIpConfig::default();
    bad_ct.set_reject_content_type("text/plain\r\nX: 1".to_owned());
    assert!(matches!(
        GeoIpEngine::compile(bad_ct),
        Err(GeoIpError::InvalidHeaderValue(_))
    ));
    let mut empty_ct: GeoIpConfig = GeoIpConfig::default();
    empty_ct.set_reject_content_type(String::new());
    assert!(matches!(
        GeoIpEngine::compile(empty_ct),
        Err(GeoIpError::InvalidHeaderValue(_))
    ));
    assert!(matches!(
        GeoIpEngine::compile(GeoIpConfig::default().with_exempt_path("bad")),
        Err(GeoIpError::InvalidPath(_))
    ));
    assert!(matches!(
        GeoIpEngine::compile(GeoIpConfig::default().with_exempt_prefix("bad")),
        Err(GeoIpError::InvalidPath(_))
    ));
    assert!(matches!(
        GeoIpEngine::compile(GeoIpConfig::default().with_include_prefix("bad")),
        Err(GeoIpError::InvalidPath(_))
    ));
    assert!(
        GeoIpConfig::default()
            .with_cidr_record("bad", GeoRecord::default())
            .is_err()
    );
    assert!(GeoIpConfig::default().with_allow_country("123").is_err());
    assert!(GeoIpConfig::default().with_deny_country("123").is_err());
    assert!(GeoIpConfig::default().with_allow_continent("ZZ").is_err());
    assert!(GeoIpConfig::default().with_deny_continent("ZZ").is_err());
    assert!(GeoIpConfig::default().with_trusted_proxy("bad").is_err());
    let mut entries: Vec<GeoCidrEntry> = Vec::with_capacity(MAX_GEO_RECORDS + 1);
    for idx in 0..=MAX_GEO_RECORDS {
        let rec: GeoRecord = GeoRecord::new(*b"US", *b"NA", (idx + 1) as u32, 0);
        entries.push(GeoCidrEntry::new(
            GeoCidr::V4 {
                addr: idx as u32,
                prefix_len: 32,
            },
            rec,
        ));
    }
    let mut over_cfg: GeoIpConfig = GeoIpConfig::default();
    over_cfg.set_entries(entries);
    assert!(matches!(
        GeoIpEngine::compile(over_cfg),
        Err(GeoIpError::TooManyRecords(_))
    ));
}

#[test]
fn test_trusted_proxy_extraction_headers_and_peeling() {
    let us: GeoRecord = GeoRecord::new(*b"US", *b"NA", 64512, 0);
    let de: GeoRecord = GeoRecord::new(*b"DE", *b"EU", 64513, 0);
    let jp: GeoRecord = GeoRecord::new(*b"JP", *b"AS", 64514, 0);
    let cfg: GeoIpConfig = GeoIpConfig::default()
        .with_cidr_record("198.51.100.0/24", us)
        .expect("us")
        .with_cidr_record("203.0.113.0/24", de)
        .expect("de")
        .with_cidr_record("192.0.2.0/24", jp)
        .expect("jp")
        .with_trusted_proxy("127.0.0.1/32")
        .expect("p1")
        .with_trusted_proxy("10.0.0.0/8")
        .expect("p2")
        .with_trust_cf_connecting_ip(true)
        .with_trust_x_real_ip(true);
    let engine: GeoIpEngine = GeoIpEngine::compile(cfg).expect("compile");
    let rt: Runtime = make_runtime();
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx: Context = Context::default();
        set_request_header(ctx.get_mut_request(), "CF-Connecting-IP", "198.51.100.10");
        let l1: GeoLookup = engine.evaluate(&mut stream, &mut ctx);
        assert_eq!(
            l1.get_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
        );
        assert!(l1.get_via_proxy());
        assert_eq!(l1.get_record(), Some(us));
        let mut ctx2: Context = Context::default();
        set_request_header(
            ctx2.get_mut_request(),
            X_FORWARDED_FOR,
            "203.0.113.7, 10.0.0.2",
        );
        let l2: GeoLookup = engine.evaluate(&mut stream, &mut ctx2);
        assert_eq!(l2.get_ip(), Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        assert!(l2.get_via_proxy());
        assert_eq!(l2.get_record(), Some(de));
        let mut ctx_all_trusted: Context = Context::default();
        set_request_header(
            ctx_all_trusted.get_mut_request(),
            X_FORWARDED_FOR,
            "10.0.0.1, 10.0.0.2",
        );
        let l_all: GeoLookup = engine.evaluate(&mut stream, &mut ctx_all_trusted);
        assert_eq!(l_all.get_ip(), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        let mut ctx_fwd: Context = Context::default();
        set_request_header(
            ctx_fwd.get_mut_request(),
            FORWARDED,
            "proto=https;for=\"192.0.2.5:1234\", for=10.0.0.9",
        );
        let l3: GeoLookup = engine.evaluate(&mut stream, &mut ctx_fwd);
        assert_eq!(l3.get_ip(), Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))));
        assert_eq!(l3.get_record(), Some(jp));
        let mut ctx_fwd_all: Context = Context::default();
        set_request_header(
            ctx_fwd_all.get_mut_request(),
            FORWARDED,
            "for=10.0.0.4, for=10.0.0.5",
        );
        let l3b: GeoLookup = engine.evaluate(&mut stream, &mut ctx_fwd_all);
        assert_eq!(l3b.get_ip(), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))));
        let mut ctx_real: Context = Context::default();
        set_request_header(ctx_real.get_mut_request(), "X-Real-IP", "198.51.100.99");
        let l4: GeoLookup = engine.evaluate(&mut stream, &mut ctx_real);
        assert_eq!(
            l4.get_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
        );
        let mut ctx_bad: Context = Context::default();
        set_request_header(
            ctx_bad.get_mut_request(),
            CF_CONNECTING_IP,
            &"a".repeat(MAX_IP_HEADER_BYTES + 1),
        );
        set_request_header(ctx_bad.get_mut_request(), X_FORWARDED_FOR, "not-an-ip");
        set_request_header(ctx_bad.get_mut_request(), FORWARDED, "proto=https");
        set_request_header(ctx_bad.get_mut_request(), X_REAL_IP, "bad\r\nip");
        let l5: GeoLookup = engine.evaluate(&mut stream, &mut ctx_bad);
        assert_eq!(l5.get_ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!l5.get_via_proxy());
        let mut ctx_over: Context = Context::default();
        set_request_header(
            ctx_over.get_mut_request(),
            X_FORWARDED_FOR,
            &"x".repeat(MAX_IP_HEADER_BYTES + 1),
        );
        set_request_header(
            ctx_over.get_mut_request(),
            FORWARDED,
            &"x".repeat(MAX_IP_HEADER_BYTES + 1),
        );
        let l6: GeoLookup = engine.evaluate(&mut stream, &mut ctx_over);
        assert_eq!(l6.get_ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut ctx_ctrl: Context = Context::default();
        set_request_header(ctx_ctrl.get_mut_request(), X_FORWARDED_FOR, "10.0.0.1\r\n");
        set_request_header(ctx_ctrl.get_mut_request(), FORWARDED, "for=10.0.0.1\r\n");
        let l7: GeoLookup = engine.evaluate(&mut stream, &mut ctx_ctrl);
        assert_eq!(l7.get_ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut ctx_case: Context = Context::default();
        let mut other_vals: VecDeque<String> = VecDeque::new();
        other_vals.push_back("ignore".to_owned());
        let _: Option<VecDeque<String>> = ctx_case
            .get_mut_request()
            .get_mut_headers()
            .insert("X-Other-Hdr-Xyz".to_owned(), other_vals);
        let mut xff_vals: VecDeque<String> = VecDeque::new();
        xff_vals.push_back("198.51.100.77".to_owned());
        let _: Option<VecDeque<String>> = ctx_case
            .get_mut_request()
            .get_mut_headers()
            .insert("X-Forwarded-For".to_owned(), xff_vals);
        let l8: GeoLookup = engine.evaluate(&mut stream, &mut ctx_case);
        assert_eq!(
            l8.get_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );
        let mut ctx_short_param: Context = Context::default();
        set_request_header(
            ctx_short_param.get_mut_request(),
            FORWARDED,
            "a;for=192.0.2.8",
        );
        let l9: GeoLookup = engine.evaluate(&mut stream, &mut ctx_short_param);
        assert_eq!(l9.get_ip(), Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8))));
    });
    let mut hop1_cfg: GeoIpConfig = GeoIpConfig::default()
        .with_trusted_proxy("127.0.0.1/32")
        .expect("p1")
        .with_trusted_proxy("10.0.0.0/8")
        .expect("p2");
    hop1_cfg.set_max_trusted_hops(1);
    let hop1_engine: GeoIpEngine = GeoIpEngine::compile(hop1_cfg).expect("hop1");
    let mut no_hdr_cfg: GeoIpConfig = GeoIpConfig::default()
        .with_trusted_proxy("127.0.0.1/32")
        .expect("p1")
        .with_trust_x_real_ip(false);
    no_hdr_cfg.set_trust_x_forwarded_for(false);
    no_hdr_cfg.set_trust_forwarded(false);
    let no_hdr_engine: GeoIpEngine = GeoIpEngine::compile(no_hdr_cfg).expect("no_hdr");
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_xff_hop: Context = Context::default();
        set_request_header(
            ctx_xff_hop.get_mut_request(),
            X_FORWARDED_FOR,
            "10.0.0.1, 10.0.0.2, 10.0.0.3",
        );
        assert_eq!(
            hop1_engine.evaluate(&mut stream, &mut ctx_xff_hop).get_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        let mut ctx_fwd_hop: Context = Context::default();
        set_request_header(
            ctx_fwd_hop.get_mut_request(),
            FORWARDED,
            "for=10.0.0.1, for=10.0.0.2, for=10.0.0.3",
        );
        assert_eq!(
            hop1_engine.evaluate(&mut stream, &mut ctx_fwd_hop).get_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        let mut ctx_no_hdr: Context = Context::default();
        set_request_header(
            ctx_no_hdr.get_mut_request(),
            X_FORWARDED_FOR,
            "198.51.100.1",
        );
        assert_eq!(
            no_hdr_engine
                .evaluate(&mut stream, &mut ctx_no_hdr)
                .get_ip(),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    });
    let mut hop0_cfg: GeoIpConfig = GeoIpConfig::default()
        .with_trusted_proxy("127.0.0.1/32")
        .expect("p");
    hop0_cfg.set_max_trusted_hops(0);
    let hop0_engine: GeoIpEngine = GeoIpEngine::compile(hop0_cfg).expect("hop0");
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx: Context = Context::default();
        set_request_header(ctx.get_mut_request(), X_FORWARDED_FOR, "198.51.100.1");
        let res: GeoLookup = hop0_engine.evaluate(&mut stream, &mut ctx);
        assert_eq!(res.get_ip(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!res.get_via_proxy());
    });
}

#[test]
fn test_policies_modes_enrichment_scoping_and_metrics() {
    let us: GeoRecord = GeoRecord::new(*b"US", *b"NA", 64512, GEO_FLAG_NONE);
    let de: GeoRecord = GeoRecord::new(*b"DE", *b"EU", 64513, GEO_FLAG_DATACENTER);
    let tor: GeoRecord = GeoRecord::new(*b"US", *b"NA", 64512, GEO_FLAG_TOR);
    let bad_asn: GeoRecord = GeoRecord::new(*b"US", *b"NA", 64999, GEO_FLAG_NONE);
    let zero_asn: GeoRecord = GeoRecord::new(*b"US", *b"NA", 0, GEO_FLAG_NONE);
    let other_asn: GeoRecord = GeoRecord::new(*b"US", *b"NA", 64515, GEO_FLAG_NONE);
    let mut cfg: GeoIpConfig = GeoIpConfig::default()
        .with_cidr_record("198.51.100.1/32", us)
        .expect("e1")
        .with_cidr_record("198.51.100.2/32", de)
        .expect("e2")
        .with_cidr_record("198.51.100.3/32", tor)
        .expect("e3")
        .with_cidr_record("198.51.100.4/32", bad_asn)
        .expect("e4")
        .with_cidr_record("198.51.100.5/32", zero_asn)
        .expect("e5")
        .with_cidr_record("198.51.100.6/32", other_asn)
        .expect("e6")
        .with_trusted_proxy("127.0.0.1/32")
        .expect("p")
        .with_allow_country("US")
        .expect("ac")
        .with_deny_country("KP")
        .expect("dc")
        .with_allow_continent("NA")
        .expect("aco")
        .with_deny_continent("AN")
        .expect("dco")
        .with_allow_asn(64512)
        .with_deny_asn(64999)
        .with_deny_flags(GEO_FLAG_TOR)
        .with_block_unknown_geo(true)
        .with_block_unknown_ip(true)
        .with_enrich_request_headers(true)
        .with_enrich_response_headers(true)
        .with_include_prefix("/api")
        .with_exempt_prefix("/api/public")
        .with_allowed_methods(METHOD_MASK_GET | METHOD_MASK_POST);
    for idx in 0..10 {
        cfg = cfg.with_exempt_path(format!("/api/exempt{idx}"));
    }
    let engine: GeoIpEngine = GeoIpEngine::compile(cfg).expect("compile");
    let rt: Runtime = make_runtime();
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_ok: Context = Context::default();
        ctx_ok.get_mut_request().set_method(Method::Get);
        ctx_ok.get_mut_request().set_path("/api/data".to_owned());
        set_request_header(ctx_ok.get_mut_request(), X_FORWARDED_FOR, "198.51.100.1");
        let l_ok: GeoLookup = engine.evaluate(&mut stream, &mut ctx_ok);
        assert_eq!(l_ok.get_decision(), GeoDecision::Allowed);
        assert_eq!(
            ctx_ok
                .get_request()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_COUNTRY),
            Some("US".to_owned())
        );
        assert_eq!(
            ctx_ok
                .get_request()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_CONTINENT),
            Some("NA".to_owned())
        );
        assert_eq!(
            ctx_ok
                .get_request()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_ASN),
            Some("64512".to_owned())
        );
        assert_eq!(
            ctx_ok
                .get_response()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_COUNTRY),
            Some("US".to_owned())
        );
        let mut ctx_tor: Context = Context::default();
        ctx_tor.get_mut_request().set_method(Method::Get);
        ctx_tor.get_mut_request().set_path("/api/data".to_owned());
        set_request_header(ctx_tor.get_mut_request(), X_FORWARDED_FOR, "198.51.100.3");
        assert_eq!(
            engine.evaluate(&mut stream, &mut ctx_tor).get_decision(),
            GeoDecision::Blocked(GeoBlockReason::RiskFlagDenied)
        );
        let mut ctx_not_allowed: Context = Context::default();
        ctx_not_allowed.get_mut_request().set_method(Method::Get);
        ctx_not_allowed
            .get_mut_request()
            .set_path("/api/data".to_owned());
        set_request_header(
            ctx_not_allowed.get_mut_request(),
            X_FORWARDED_FOR,
            "198.51.100.2",
        );
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_not_allowed)
                .get_decision(),
            GeoDecision::Blocked(GeoBlockReason::CountryNotAllowed)
        );
        let mut ctx_asn_deny: Context = Context::default();
        ctx_asn_deny.get_mut_request().set_method(Method::Get);
        ctx_asn_deny
            .get_mut_request()
            .set_path("/api/data".to_owned());
        set_request_header(
            ctx_asn_deny.get_mut_request(),
            X_FORWARDED_FOR,
            "198.51.100.4",
        );
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_asn_deny)
                .get_decision(),
            GeoDecision::Blocked(GeoBlockReason::AsnDenied)
        );
        let mut ctx_asn_not: Context = Context::default();
        ctx_asn_not.get_mut_request().set_method(Method::Get);
        ctx_asn_not
            .get_mut_request()
            .set_path("/api/data".to_owned());
        set_request_header(
            ctx_asn_not.get_mut_request(),
            X_FORWARDED_FOR,
            "198.51.100.5",
        );
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_asn_not)
                .get_decision(),
            GeoDecision::Blocked(GeoBlockReason::AsnNotAllowed)
        );
        let mut ctx_asn_not2: Context = Context::default();
        ctx_asn_not2.get_mut_request().set_method(Method::Get);
        ctx_asn_not2
            .get_mut_request()
            .set_path("/api/data".to_owned());
        set_request_header(
            ctx_asn_not2.get_mut_request(),
            X_FORWARDED_FOR,
            "198.51.100.6",
        );
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_asn_not2)
                .get_decision(),
            GeoDecision::Blocked(GeoBlockReason::AsnNotAllowed)
        );
        let mut ctx_unk_geo: Context = Context::default();
        ctx_unk_geo.get_mut_request().set_method(Method::Get);
        ctx_unk_geo
            .get_mut_request()
            .set_path("/api/data".to_owned());
        set_request_header(
            ctx_unk_geo.get_mut_request(),
            X_FORWARDED_FOR,
            "198.51.100.99",
        );
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_unk_geo)
                .get_decision(),
            GeoDecision::Blocked(GeoBlockReason::UnknownGeo)
        );
        let mut ctx_ex_method: Context = Context::default();
        ctx_ex_method.get_mut_request().set_method(Method::Delete);
        ctx_ex_method
            .get_mut_request()
            .set_path("/api/data".to_owned());
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_ex_method)
                .get_decision(),
            GeoDecision::Exempted
        );
        let mut ctx_ex_inc: Context = Context::default();
        ctx_ex_inc.get_mut_request().set_method(Method::Get);
        ctx_ex_inc.get_mut_request().set_path("/other".to_owned());
        assert_eq!(
            engine.evaluate(&mut stream, &mut ctx_ex_inc).get_decision(),
            GeoDecision::Exempted
        );
        let mut ctx_ex_set: Context = Context::default();
        ctx_ex_set.get_mut_request().set_method(Method::Get);
        ctx_ex_set
            .get_mut_request()
            .set_path("/api/exempt3".to_owned());
        assert_eq!(
            engine.evaluate(&mut stream, &mut ctx_ex_set).get_decision(),
            GeoDecision::Exempted
        );
        let mut ctx_ex_pref: Context = Context::default();
        ctx_ex_pref.get_mut_request().set_method(Method::Get);
        ctx_ex_pref
            .get_mut_request()
            .set_path("/api/public/info".to_owned());
        assert_eq!(
            engine
                .evaluate(&mut stream, &mut ctx_ex_pref)
                .get_decision(),
            GeoDecision::Exempted
        );
        let mut empty_stream: Stream = make_no_peer_stream();
        let mut ctx_no_ip: Context = Context::default();
        ctx_no_ip.get_mut_request().set_method(Method::Get);
        ctx_no_ip.get_mut_request().set_path("/api/data".to_owned());
        assert_eq!(
            engine
                .evaluate(&mut empty_stream, &mut ctx_no_ip)
                .get_decision(),
            GeoDecision::Blocked(GeoBlockReason::UnknownClientIp)
        );
    });
    let snap: GeoIpMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_evaluated(), 12);
    assert_eq!(snap.get_allowed(), 1);
    assert_eq!(snap.get_blocked(), 7);
    assert_eq!(snap.get_enriched(), 1);
    assert_eq!(snap.get_exempted(), 4);
    assert_eq!(snap.get_unknown_ip(), 1);
    assert_eq!(snap.get_unknown_geo(), 1);
    assert_eq!(snap.get_blocked_country(), 1);
    assert_eq!(snap.get_blocked_asn(), 3);
    assert_eq!(snap.get_blocked_flag(), 1);
    let cont_deny_cfg: GeoIpConfig = GeoIpConfig::default()
        .with_cidr_record(
            "198.51.100.1/32",
            GeoRecord::new(*b"KP", *b"AS", 1, GEO_FLAG_PROXY),
        )
        .expect("e1")
        .with_cidr_record(
            "198.51.100.2/32",
            GeoRecord::new(*b"DE", *b"EU", 2, GEO_FLAG_NONE),
        )
        .expect("e2")
        .with_cidr_record(
            "198.51.100.3/32",
            GeoRecord::new(*b"BR", *b"SA", 3, GEO_FLAG_NONE),
        )
        .expect("e3")
        .with_trusted_proxy("127.0.0.1/32")
        .expect("p")
        .with_deny_country("KP")
        .expect("dc")
        .with_deny_continent("EU")
        .expect("dco")
        .with_allow_continent("NA")
        .expect("aco")
        .with_mode(GeoIpMode::Monitor)
        .with_block_unknown_ip(true)
        .with_exempt_path("/health")
        .with_enrich_request_headers(true)
        .with_enrich_response_headers(true);
    let mon_engine: GeoIpEngine = GeoIpEngine::compile(cont_deny_cfg).expect("mon");
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_ex: Context = Context::default();
        ctx_ex.get_mut_request().set_path("/health".to_owned());
        assert_eq!(
            mon_engine.evaluate(&mut stream, &mut ctx_ex).get_decision(),
            GeoDecision::Exempted
        );
        let mut ctx_c: Context = Context::default();
        set_request_header(ctx_c.get_mut_request(), X_FORWARDED_FOR, "198.51.100.1");
        assert_eq!(
            mon_engine.evaluate(&mut stream, &mut ctx_c).get_decision(),
            GeoDecision::MonitoredBlocked(GeoBlockReason::CountryDenied)
        );
        assert_eq!(
            ctx_c
                .get_request()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_FLAGS),
            Some("proxy".to_owned())
        );
        assert_eq!(
            ctx_c
                .get_response()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_FLAGS),
            Some("proxy".to_owned())
        );
        let mut ctx_co1: Context = Context::default();
        set_request_header(ctx_co1.get_mut_request(), X_FORWARDED_FOR, "198.51.100.2");
        assert_eq!(
            mon_engine
                .evaluate(&mut stream, &mut ctx_co1)
                .get_decision(),
            GeoDecision::MonitoredBlocked(GeoBlockReason::ContinentDenied)
        );
        let mut ctx_co2: Context = Context::default();
        set_request_header(ctx_co2.get_mut_request(), X_FORWARDED_FOR, "198.51.100.3");
        assert_eq!(
            mon_engine
                .evaluate(&mut stream, &mut ctx_co2)
                .get_decision(),
            GeoDecision::MonitoredBlocked(GeoBlockReason::ContinentNotAllowed)
        );
        let mut empty_stream: Stream = make_no_peer_stream();
        let mut ctx_no_ip: Context = Context::default();
        assert_eq!(
            mon_engine
                .evaluate(&mut empty_stream, &mut ctx_no_ip)
                .get_decision(),
            GeoDecision::MonitoredBlocked(GeoBlockReason::UnknownClientIp)
        );
    });
    let mon_snap: GeoIpMetricsSnapshot = mon_engine.metrics();
    assert_eq!(mon_snap.get_monitored(), 4);
    assert_eq!(mon_snap.get_blocked_continent(), 2);
    let enrich_cfg: GeoIpConfig = GeoIpConfig::default()
        .with_mode(GeoIpMode::EnrichOnly)
        .with_block_unknown_ip(true)
        .with_block_unknown_geo(true)
        .with_deny_country("US")
        .expect("dc");
    let enrich_engine: GeoIpEngine = GeoIpEngine::compile(enrich_cfg).expect("enrich");
    rt.block_on(async {
        let mut empty_stream: Stream = make_no_peer_stream();
        let mut ctx_no_ip: Context = Context::default();
        assert_eq!(
            enrich_engine
                .evaluate(&mut empty_stream, &mut ctx_no_ip)
                .get_decision(),
            GeoDecision::Allowed
        );
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_unk: Context = Context::default();
        assert_eq!(
            enrich_engine
                .evaluate(&mut stream, &mut ctx_unk)
                .get_decision(),
            GeoDecision::Allowed
        );
    });
    let open_cfg: GeoIpConfig = GeoIpConfig::default();
    let open_engine: GeoIpEngine = GeoIpEngine::compile(open_cfg).expect("open");
    rt.block_on(async {
        let mut empty_stream: Stream = make_no_peer_stream();
        let mut ctx_no_ip: Context = Context::default();
        assert_eq!(
            open_engine
                .evaluate(&mut empty_stream, &mut ctx_no_ip)
                .get_decision(),
            GeoDecision::Allowed
        );
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_unk: Context = Context::default();
        assert_eq!(
            open_engine
                .evaluate(&mut stream, &mut ctx_unk)
                .get_decision(),
            GeoDecision::Allowed
        );
    });
    let empty_rec_cfg: GeoIpConfig = GeoIpConfig::default()
        .with_cidr_record("127.0.0.1/32", GeoRecord::default())
        .expect("e")
        .with_enrich_request_headers(true);
    let empty_rec_engine: GeoIpEngine = GeoIpEngine::compile(empty_rec_cfg).expect("er");
    let full_rec: GeoRecord = GeoRecord::new(*b"US", *b"NA", 13335, GEO_FLAG_BOT);
    let req_only_engine: GeoIpEngine = GeoIpEngine::compile(
        GeoIpConfig::default()
            .with_cidr_record("127.0.0.1/32", full_rec)
            .expect("e")
            .with_enrich_request_headers(true)
            .with_enrich_response_headers(false),
    )
    .expect("req_only");
    let resp_only_engine: GeoIpEngine = GeoIpEngine::compile(
        GeoIpConfig::default()
            .with_cidr_record("127.0.0.1/32", full_rec)
            .expect("e")
            .with_enrich_request_headers(false)
            .with_enrich_response_headers(true),
    )
    .expect("resp_only");
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx: Context = Context::default();
        assert_eq!(
            empty_rec_engine
                .evaluate(&mut stream, &mut ctx)
                .get_decision(),
            GeoDecision::Allowed
        );
        assert_eq!(empty_rec_engine.metrics().get_enriched(), 0);
        let mut ctx_req: Context = Context::default();
        assert_eq!(
            req_only_engine
                .evaluate(&mut stream, &mut ctx_req)
                .get_decision(),
            GeoDecision::Allowed
        );
        assert!(
            ctx_req
                .get_request()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_FLAGS)
                .is_some()
        );
        assert!(
            ctx_req
                .get_response()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_FLAGS)
                .is_none()
        );
        let mut ctx_resp: Context = Context::default();
        assert_eq!(
            resp_only_engine
                .evaluate(&mut stream, &mut ctx_resp)
                .get_decision(),
            GeoDecision::Allowed
        );
        assert!(
            ctx_resp
                .get_request()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_FLAGS)
                .is_none()
        );
        assert!(
            ctx_resp
                .get_response()
                .try_get_header_front(DEFAULT_GEOIP_HEADER_FLAGS)
                .is_some()
        );
    });
}

#[test]
fn test_global_plugin_hook_and_wire_responses() {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().expect("lock");
    let rt: Runtime = make_runtime();
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx: Context = Context::default();
        assert!(GeoIpPlugin::engine().is_none());
        assert!(GeoIpPlugin::metrics().is_none());
        assert!(GeoIpPlugin::get_lookup(&ctx).is_none());
        assert_eq!(
            GeoIpHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let hook: GeoIpHook = GeoIpHook::new(&mut stream, &mut ctx).await;
        assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Continue);
        let cfg: GeoIpConfig = GeoIpConfig::default()
            .with_cidr_record("198.51.100.1/32", GeoRecord::new(*b"US", *b"NA", 100, 0))
            .expect("us")
            .with_cidr_record("203.0.113.1/32", GeoRecord::new(*b"KP", *b"AS", 200, 0))
            .expect("kp")
            .with_trusted_proxy("127.0.0.1/32")
            .expect("p")
            .with_deny_country("KP")
            .expect("dc")
            .with_reject_response(
                HttpStatus::UnavailableForLegalReasons,
                b"geo blocked".to_vec(),
            );
        let engine: GeoIpEngine = GeoIpPlugin::init(cfg.clone()).expect("init");
        assert!(matches!(
            GeoIpPlugin::init(cfg),
            Err(GeoIpError::AlreadyInitialized)
        ));
        assert!(GeoIpPlugin::engine().is_some());
        let mut ctx_ok: Context = Context::default();
        set_request_header(ctx_ok.get_mut_request(), X_FORWARDED_FOR, "198.51.100.1");
        assert_eq!(
            GeoIpHook::try_handle_sync(&mut stream, &mut ctx_ok),
            Some(Status::Continue)
        );
        assert_eq!(
            GeoIpPlugin::get_lookup(&ctx_ok)
                .expect("lookup")
                .get_decision(),
            GeoDecision::Allowed
        );
        let mut ctx_ok2: Context = Context::default();
        set_request_header(ctx_ok2.get_mut_request(), X_FORWARDED_FOR, "198.51.100.1");
        let hook_ok: GeoIpHook = GeoIpHook::new(&mut stream, &mut ctx_ok2).await;
        assert_eq!(
            hook_ok.handle(&mut stream, &mut ctx_ok2).await,
            Status::Continue
        );
        let (mut stream_block, mut client_block): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_block: Context = Context::default();
        set_request_header(ctx_block.get_mut_request(), X_FORWARDED_FOR, "203.0.113.1");
        assert_eq!(
            GeoIpHook::try_handle_sync(&mut stream_block, &mut ctx_block),
            None
        );
        let hook_blk: GeoIpHook = GeoIpHook::new(&mut stream_block, &mut ctx_block).await;
        assert_eq!(
            hook_blk.handle(&mut stream_block, &mut ctx_block).await,
            Status::Reject
        );
        drop(stream_block);
        let mut wire: Vec<u8> = Vec::new();
        let _: usize = client_block.read_to_end(&mut wire).await.expect("read");
        let wire_str: String = String::from_utf8(wire).expect("utf8");
        assert!(wire_str.starts_with("HTTP/1.1 451 Unavailable For Legal Reasons\r\n"));
        assert!(wire_str.ends_with("\r\n\r\ngeo blocked"));
        let (mut stream_head, mut client_head): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_head: Context = Context::default();
        ctx_head.get_mut_request().set_method(Method::Head);
        set_request_header(ctx_head.get_mut_request(), X_FORWARDED_FOR, "203.0.113.1");
        let hook_head: GeoIpHook = GeoIpHook::new(&mut stream_head, &mut ctx_head).await;
        assert_eq!(
            hook_head.handle(&mut stream_head, &mut ctx_head).await,
            Status::Reject
        );
        drop(stream_head);
        let mut head_wire: Vec<u8> = Vec::new();
        let _: usize = client_head
            .read_to_end(&mut head_wire)
            .await
            .expect("read head");
        let head_str: String = String::from_utf8(head_wire).expect("utf8");
        assert!(head_str.starts_with("HTTP/1.1 451 Unavailable For Legal Reasons\r\n"));
        assert!(head_str.ends_with("\r\n\r\n"));
        let (mut stream_h2, mut client_h2): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_h2: Context = Context::default();
        ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
        set_request_header(ctx_h2.get_mut_request(), X_FORWARDED_FOR, "203.0.113.1");
        engine
            .send_reject_response(&mut stream_h2, &mut ctx_h2)
            .await;
        drop(stream_h2);
        let mut h2_wire: Vec<u8> = Vec::new();
        let _: usize = client_h2.read_to_end(&mut h2_wire).await.expect("read h2");
        assert!(String::from_utf8_lossy(&h2_wire).contains("451"));
        assert!(GeoIpPlugin::metrics().expect("metrics").get_evaluated() >= 4);
        assert!(find_header_values(&RequestHeaders::default(), X_FORWARDED_FOR).is_none());
        let empty_hdrs: RequestHeaders = RequestHeaders::default();
        assert!(
            resolve_client_ip(
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)),
                &empty_hdrs,
                &engine.inner,
            )
            .is_some()
        );
        let mut non_empty_hdrs: RequestHeaders = RequestHeaders::default();
        non_empty_hdrs.insert(
            X_FORWARDED_FOR.to_owned(),
            VecDeque::from(["203.0.113.9".to_owned()]),
        );
        assert_eq!(
            resolve_client_ip(
                Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                    8080,
                )),
                &non_empty_hdrs,
                &engine.inner,
            ),
            Some((IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), false))
        );
        let mut req_reuse: Request = Request::default();
        set_request_header_lower_reused(&mut req_reuse, "x-geo-country", "US");
        set_request_header_lower_reused(&mut req_reuse, "x-geo-country", "US");
        set_request_header_lower_reused(&mut req_reuse, "x-geo-country", "DE");
        req_reuse
            .get_mut_headers()
            .get_mut("x-geo-country")
            .unwrap()
            .push_back("extra".to_owned());
        set_request_header_lower_reused(&mut req_reuse, "x-geo-country", "FR");
        let mut ctx_reuse: Context = Context::default();
        set_request_header(ctx_reuse.get_mut_request(), X_FORWARDED_FOR, "198.51.100.1");
        let _: GeoLookup = engine.evaluate(&mut stream, &mut ctx_reuse);
        let _: GeoLookup = engine.evaluate(&mut stream, &mut ctx_reuse);
        let shared_geo: ArcAnySendSync = Arc::clone(
            ctx_reuse
                .get_attributes()
                .get(ATTR_GEO_INFO_MAP_KEY)
                .unwrap(),
        );
        let _: GeoLookup = engine.evaluate(&mut stream, &mut ctx_reuse);
        drop(shared_geo);
        let _: Option<ArcAnySendSync> = ctx_reuse
            .get_mut_attributes()
            .insert(ATTR_GEO_INFO_MAP_KEY.to_owned(), Arc::new(1u8));
        let _: GeoLookup = engine.evaluate(&mut stream, &mut ctx_reuse);
        let pref_only_cfg: GeoIpConfig = GeoIpConfig {
            exempt_prefixes: vec!["/health".to_owned()],
            ..GeoIpConfig::default()
        };
        let pref_only_geo: GeoIpEngine = GeoIpEngine::compile(pref_only_cfg).unwrap();
        let dup_v6_cfg: GeoIpConfig = GeoIpConfig::default()
            .with_cidr_record("10.0.0.0/8", GeoRecord::new(*b"US", *b"NA", 1, 0))
            .unwrap()
            .with_cidr_record("11.0.0.0/8", GeoRecord::new(*b"CA", *b"NA", 2, 0))
            .unwrap()
            .with_cidr_record("2001:db8::/32", GeoRecord::new(*b"US", *b"NA", 1, 0))
            .unwrap()
            .with_cidr_record("2001:db8::/32", GeoRecord::new(*b"CA", *b"NA", 2, 0))
            .unwrap();
        let _: GeoIpEngine = GeoIpEngine::compile(dup_v6_cfg).unwrap();
        let mut ctx_pref: Context = Context::default();
        ctx_pref
            .get_mut_request()
            .set_path("/health/live".to_owned());
        assert_eq!(
            pref_only_geo
                .evaluate(&mut stream, &mut ctx_pref)
                .get_decision(),
            GeoDecision::Exempted
        );
        let mut bad_geo_cfg: GeoIpConfig = GeoIpConfig::default();
        bad_geo_cfg.set_country_header("invalid\r\nheader".to_owned());
        assert!(GeoIpPlugin::init(bad_geo_cfg).is_err());

        assert!(prefix_matches_path(ROOT_PATH, "/anything"));
        assert_eq!(parse_forwarded_ip_token("   "), None);
        assert_eq!(parse_forwarded_ip_token("\"\""), None);
        assert_eq!(
            parse_forwarded_ip_token("\"203.0.113.5\""),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert_eq!(
            parse_forwarded_ip_token("203.0.113.5:8080"),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        let mut fhv_hdrs: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = fhv_hdrs.insert(
            "X-Other-15-Byte".to_owned(),
            VecDeque::from(["0".to_owned()]),
        );
        let _: Option<VecDeque<String>> = fhv_hdrs.insert(
            "X-Forwarded-For".to_owned(),
            VecDeque::from(["203.0.113.8".to_owned()]),
        );
        let _: Option<VecDeque<String>> =
            fhv_hdrs.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
        assert!(find_header_values(&fhv_hdrs, "x-other").is_some());
        assert!(find_header_values(&fhv_hdrs, X_FORWARDED_FOR).is_some());
        assert!(find_header_values(&fhv_hdrs, "x-missing").is_none());

        let trusted_peer: Option<SocketAddr> = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            8080,
        ));
        let ci_geo_all: GeoIpEngine = GeoIpEngine::compile(
            GeoIpConfig::default()
                .with_trusted_proxy("127.0.0.1/32")
                .unwrap()
                .with_trust_cf_connecting_ip(true)
                .with_trust_x_real_ip(true),
        )
        .unwrap();
        let mut ci_cf: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ci_cf.insert(
            "CF-Connecting-IP".to_owned(),
            VecDeque::from(["203.0.113.10".to_owned()]),
        );
        let _: Option<VecDeque<String>> = ci_cf.insert(
            "X-NineLen".to_owned(),
            VecDeque::from(["ignored".to_owned()]),
        );
        let _: Option<VecDeque<String>> = ci_cf.insert(
            "X-Other-16-Bytes".to_owned(),
            VecDeque::from(["ignored".to_owned()]),
        );
        assert_eq!(
            resolve_client_ip(trusted_peer, &ci_cf, &ci_geo_all.inner),
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), true))
        );
        let mut ci_fwd: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ci_fwd.insert(
            "Forwarded".to_owned(),
            VecDeque::from(["for=203.0.113.11".to_owned()]),
        );
        assert_eq!(
            resolve_client_ip(trusted_peer, &ci_fwd, &ci_geo_all.inner),
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)), true))
        );
        let mut ci_real: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ci_real.insert(
            "X-Real-IP".to_owned(),
            VecDeque::from(["203.0.113.12".to_owned()]),
        );
        assert_eq!(
            resolve_client_ip(trusted_peer, &ci_real, &ci_geo_all.inner),
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12)), true))
        );
        let mut ci_none_cfg: GeoIpConfig = GeoIpConfig::default()
            .with_trusted_proxy("127.0.0.1/32")
            .unwrap()
            .with_trust_cf_connecting_ip(false)
            .with_trust_x_real_ip(false);
        ci_none_cfg.set_trust_x_forwarded_for(false);
        ci_none_cfg.set_trust_forwarded(false);
        let ci_geo_none: GeoIpEngine = GeoIpEngine::compile(ci_none_cfg).unwrap();
        let mut ci_all_hdrs: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ci_all_hdrs.insert(
            "CF-Connecting-IP".to_owned(),
            VecDeque::from(["203.0.113.10".to_owned()]),
        );
        let _: Option<VecDeque<String>> = ci_all_hdrs.insert(
            "X-Forwarded-For".to_owned(),
            VecDeque::from(["203.0.113.10".to_owned()]),
        );
        let _: Option<VecDeque<String>> = ci_all_hdrs.insert(
            "Forwarded".to_owned(),
            VecDeque::from(["for=203.0.113.10".to_owned()]),
        );
        let _: Option<VecDeque<String>> = ci_all_hdrs.insert(
            "X-Real-IP".to_owned(),
            VecDeque::from(["203.0.113.10".to_owned()]),
        );
        assert_eq!(
            resolve_client_ip(trusted_peer, &ci_all_hdrs, &ci_geo_none.inner),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), false))
        );

        let mut asn_buf: [u8; 16] = [0u8; 16];
        assert_eq!(format_asn_stack(5, &mut asn_buf), "5");
        assert_eq!(format_asn_stack(42, &mut asn_buf), "42");
        assert_eq!(format_asn_stack(64512, &mut asn_buf), "64512");

        let mut small_attr_ctx: Context = Context::default();
        small_attr_ctx.set_attribute("unrelated", "1".to_owned());
        assert!(find_attr_ref(small_attr_ctx.get_attributes(), ATTR_GEO_INFO_MAP_KEY).is_none());
        let sample_lookup: GeoLookup = GeoLookup {
            ip: None,
            via_proxy: false,
            record: None,
            decision: GeoDecision::Allowed,
        };
        store_geo_lookup(&mut small_attr_ctx, sample_lookup);
        assert!(find_attr_ref(small_attr_ctx.get_attributes(), ATTR_GEO_INFO_MAP_KEY).is_some());

        let mut large_attr_ctx: Context = Context::default();
        for idx in 0..20usize {
            large_attr_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
        }
        assert!(find_attr_ref(large_attr_ctx.get_attributes(), ATTR_GEO_INFO_MAP_KEY).is_none());
        store_geo_lookup(&mut large_attr_ctx, sample_lookup);
        store_geo_lookup(&mut large_attr_ctx, sample_lookup);
        assert!(find_attr_ref(large_attr_ctx.get_attributes(), ATTR_GEO_INFO_MAP_KEY).is_some());

        let mut big_asn_cfg: GeoIpConfig = GeoIpConfig::default();
        for asn in 100u32..110u32 {
            big_asn_cfg = big_asn_cfg.with_allow_asn(asn);
        }
        for asn in 200u32..210u32 {
            big_asn_cfg = big_asn_cfg.with_deny_asn(asn);
        }
        let big_asn_geo: GeoIpEngine = GeoIpEngine::compile(big_asn_cfg).unwrap();
        assert_eq!(
            big_asn_geo
                .inner
                .check_policy(Some(GeoRecord::new(*b"US", *b"NA", 205, 0))),
            Some(GeoBlockReason::AsnDenied)
        );
        assert_eq!(
            big_asn_geo
                .inner
                .check_policy(Some(GeoRecord::new(*b"US", *b"NA", 0, 0))),
            Some(GeoBlockReason::AsnNotAllowed)
        );
        assert_eq!(
            big_asn_geo
                .inner
                .check_policy(Some(GeoRecord::new(*b"US", *b"NA", 999, 0))),
            Some(GeoBlockReason::AsnNotAllowed)
        );
        assert_eq!(
            big_asn_geo
                .inner
                .check_policy(Some(GeoRecord::new(*b"US", *b"NA", 105, 0))),
            None
        );

        let root_route_geo: GeoIpEngine = GeoIpEngine::compile(
            GeoIpConfig::default()
                .with_exempt_path("/")
                .with_exempt_path("/healthz")
                .with_exempt_prefix("/")
                .with_include_prefix("/"),
        )
        .unwrap();
        assert!(root_route_geo.inner.is_exempt("/", &Method::Get));
        assert!(root_route_geo.inner.is_exempt("/any", &Method::Get));

        let scoped_route_geo: GeoIpEngine = GeoIpEngine::compile(
            GeoIpConfig::default()
                .with_include_prefix("/api")
                .with_exempt_path("/api/ping")
                .with_exempt_prefix("/api/public"),
        )
        .unwrap();
        assert!(scoped_route_geo.inner.is_exempt("/", &Method::Get));
        assert!(scoped_route_geo.inner.is_exempt("/zzz", &Method::Get));
        assert!(scoped_route_geo.inner.is_exempt("/app", &Method::Get));
        assert!(scoped_route_geo.inner.is_exempt("/api/ping", &Method::Get));
        assert!(
            scoped_route_geo
                .inner
                .is_exempt("/api/public/x", &Method::Get)
        );
        assert!(!scoped_route_geo.inner.is_exempt("/api/v1", &Method::Get));

        let exempt_only_geo: GeoIpEngine = GeoIpEngine::compile(
            GeoIpConfig::default()
                .with_exempt_path("/healthz")
                .with_exempt_prefix("/public"),
        )
        .unwrap();
        assert!(!exempt_only_geo.inner.is_exempt("/", &Method::Get));
        assert!(!exempt_only_geo.inner.is_exempt("/xhealth", &Method::Get));
        assert!(!exempt_only_geo.inner.is_exempt("/h_other", &Method::Get));
        assert!(!exempt_only_geo.inner.is_exempt("/other", &Method::Get));
        assert!(!exempt_only_geo.inner.is_exempt("/pub", &Method::Get));
        assert!(exempt_only_geo.inner.is_exempt("/public/x", &Method::Get));

        let mut set_geo_cfg: GeoIpConfig = GeoIpConfig::default();
        for idx in 0..10usize {
            set_geo_cfg = set_geo_cfg.with_exempt_path(format!("/exempt-{idx}"));
        }
        let set_geo: GeoIpEngine = GeoIpEngine::compile(set_geo_cfg).unwrap();
        assert!(set_geo.inner.is_exempt("/exempt-0", &Method::Get));
        assert!(!set_geo.inner.is_exempt("/exempt-x", &Method::Get));

        let two_geo: GeoIpEngine = GeoIpEngine::compile(
            GeoIpConfig::default()
                .with_exempt_path("/healthz")
                .with_exempt_path("/status_check"),
        )
        .unwrap();
        assert!(!two_geo.inner.is_exempt("/h_other", &Method::Get));
    });
}

#[test]
fn test_geoip_wave20_full_coverage() {
    assert_eq!(fast_parse_ipv4(b"1234567"), None);
    assert_eq!(fast_parse_ipv4(b"123.123"), None);
    assert_eq!(fast_parse_ipv4(b"1.12345"), None);
    assert_eq!(fast_parse_ipv4(b"12.12.1"), None);
    assert_eq!(fast_parse_ipv4(b"1.2.123"), None);
    assert_eq!(fast_parse_ipv4(b"1.2.3x4"), None);
    assert_eq!(fast_parse_ipv4(b"1.2.3.x"), None);
    assert_eq!(fast_parse_ipv4(b"1.2.3.4x"), None);
    let mut cfg: GeoIpConfig = GeoIpConfig::default();
    for idx in 1u8..=12u8 {
        let octet: u8 = idx * 2;
        cfg = cfg
            .with_trusted_proxy(&format!("10.0.{octet}.0/24"))
            .unwrap()
            .with_trusted_proxy(&format!("fd00:{octet}::/64"))
            .unwrap()
            .with_cidr_record(
                &format!("192.168.{octet}.0/24"),
                GeoRecord::new(*b"US", *b"NA", 100 + u32::from(idx), 0),
            )
            .unwrap()
            .with_cidr_record(
                &format!("2001:db8:{octet}::/48"),
                GeoRecord::new(*b"DE", *b"EU", 200 + u32::from(idx), 0),
            )
            .unwrap();
    }
    let eng: GeoIpEngine = GeoIpEngine::compile(cfg).unwrap();
    assert!(
        eng.inner
            .trusted_proxies
            .contains(IpAddr::V4(Ipv4Addr::new(10, 0, 10, 1)))
    );
    assert!(
        !eng.inner
            .trusted_proxies
            .contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    assert!(
        !eng.inner
            .trusted_proxies
            .contains(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1)))
    );
    assert!(
        eng.inner
            .trusted_proxies
            .contains(IpAddr::V6("fd00:10::1".parse().unwrap()))
    );
    assert!(
        !eng.inner
            .trusted_proxies
            .contains(IpAddr::V6("fd00::1".parse().unwrap()))
    );
    assert!(
        !eng.inner
            .trusted_proxies
            .contains(IpAddr::V6("fd00:99::1".parse().unwrap()))
    );
    assert!(
        eng.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 10)))
            .is_some()
    );
    assert!(
        eng.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)))
            .is_none()
    );
    assert!(
        eng.lookup_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 99, 10)))
            .is_none()
    );
    assert!(
        eng.lookup_ip(IpAddr::V6("2001:db8:10::1".parse().unwrap()))
            .is_some()
    );
    assert!(
        eng.lookup_ip(IpAddr::V6("2001:db8::1".parse().unwrap()))
            .is_none()
    );
    assert!(
        eng.lookup_ip(IpAddr::V6("2001:db8:99::1".parse().unwrap()))
            .is_none()
    );
    let small_v6_eng: GeoIpEngine = GeoIpEngine::compile(
        GeoIpConfig::default()
            .with_cidr_record("2001:db8:1::/48", GeoRecord::new(*b"DE", *b"EU", 201, 0))
            .unwrap(),
    )
    .unwrap();
    assert!(
        small_v6_eng
            .lookup_ip(IpAddr::V6("2001:db8:99::1".parse().unwrap()))
            .is_none()
    );
    assert!(is_valid_header_value_bytes(b"short"));
    assert!(is_valid_header_value_bytes(b"123456789a"));
    assert!(!is_valid_header_value_bytes(b"1234\x016789a"));
    let mut resp_reuse: Response = Response::default();
    set_response_header_reused(&mut resp_reuse, "Content-Length", "99");
    assert!(!resp_reuse.get_headers().contains_key("Content-Length"));
    set_response_header_reused(&mut resp_reuse, "X-Geo-Location", "US");
    set_response_header_reused(&mut resp_reuse, "X-Geo-Location", "US");
    set_response_header_reused(&mut resp_reuse, "X-Geo-Location", "DE");
    resp_reuse
        .get_mut_headers()
        .get_mut("X-Geo-Location")
        .unwrap()
        .push_back("extra".to_owned());
    set_response_header_reused(&mut resp_reuse, "X-Geo-Location", "FR");
    assert_eq!(
        resp_reuse
            .get_headers()
            .get("X-Geo-Location")
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("FR")
    );
}
