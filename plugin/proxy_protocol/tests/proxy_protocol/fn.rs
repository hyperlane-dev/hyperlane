use super::*;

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

fn set_req_header(req: &mut Request, name: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(value.to_owned());
    req.get_mut_headers().insert(name.to_owned(), vals);
}

fn build_v2_frame(
    ver_cmd: u8,
    fam_proto: u8,
    addr_bytes: &[u8],
    tlvs: &[(u8, &[u8])],
    append_crc32c: bool,
) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    payload.extend_from_slice(addr_bytes);
    for &(kind, value) in tlvs {
        payload.push(kind);
        payload.extend_from_slice(&(value.len() as u16).to_be_bytes());
        payload.extend_from_slice(value);
    }
    let crc_offset: Option<usize> = if append_crc32c {
        let pos: usize = PROXY_V2_HEADER_LEN + payload.len() + 3;
        payload.push(PP2_TYPE_CRC32C);
        payload.extend_from_slice(&4u16.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        Some(pos)
    } else {
        None
    };
    let mut frame: Vec<u8> = Vec::with_capacity(PROXY_V2_HEADER_LEN + payload.len());
    frame.extend_from_slice(&PROXY_V2_SIGNATURE);
    frame.push(ver_cmd);
    frame.push(fam_proto);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);
    if let Some(pos) = crc_offset {
        let crc: u32 = ProxyProtocolParser::crc32c(&frame);
        frame[pos..pos + 4].copy_from_slice(&crc.to_be_bytes());
    }
    frame
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_crc32c_known_vectors() {
    assert_eq!(ProxyProtocolParser::crc32c(b""), 0x0000_0000);
    assert_eq!(ProxyProtocolParser::crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn test_proxy_v1_tcp4_tcp6_unknown_and_errors() {
    let v4_line: &[u8] = b"PROXY TCP4 198.51.100.42 203.0.113.10 56324 443\r\nGET / HTTP/1.1\r\n";
    let (hdr, consumed): (ProxyHeader, usize) = ProxyProtocolParser::parse_v1(v4_line).unwrap();
    assert_eq!(consumed, 49);
    assert_eq!(hdr.get_version(), ProxyVersion::V1);
    assert_eq!(hdr.get_command(), ProxyCommand::Proxy);
    assert_eq!(hdr.get_family(), ProxyAddressFamily::Inet);
    assert_eq!(hdr.get_transport(), ProxyTransport::Stream);
    assert_eq!(
        hdr.try_get_source_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
    );
    assert_eq!(
        hdr.try_get_destination_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
    );
    assert_eq!(hdr.try_get_source_port(), Some(56324));
    assert_eq!(hdr.try_get_destination_port(), Some(443));

    let v6_line: &[u8] = b"PROXY TCP6 2001:db8::1 2001:db8::2 41234 8443\r\n";
    let (hdr6, len6): (ProxyHeader, usize) = ProxyProtocolParser::parse(v6_line, true).unwrap();
    assert_eq!(len6, v6_line.len());
    assert_eq!(hdr6.get_family(), ProxyAddressFamily::Inet6);
    assert_eq!(hdr6.try_get_source_port(), Some(41234));
    assert_eq!(hdr6.try_get_destination_port(), Some(8443));

    let unk_line: &[u8] = b"PROXY UNKNOWN ignored extra tokens\r\n";
    let (unk, unk_len): (ProxyHeader, usize) = ProxyProtocolParser::parse_v1(unk_line).unwrap();
    assert_eq!(unk_len, unk_line.len());
    assert_eq!(unk.get_family(), ProxyAddressFamily::Unspec);
    assert_eq!(unk.get_transport(), ProxyTransport::Unspec);
    assert_eq!(unk.try_get_source_ip(), None);

    let unk_bare: &[u8] = b"PROXY UNKNOWN\r\n";
    let (unk2, _): (ProxyHeader, usize) = ProxyProtocolParser::parse_v1(unk_bare).unwrap();
    assert_eq!(unk2.get_family(), ProxyAddressFamily::Unspec);

    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PRO"),
        Err(ProxyProtocolError::Incomplete)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"GET / HTTP/1.1\r\n"),
        Err(ProxyProtocolError::InvalidSignature)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 80 443"),
        Err(ProxyProtocolError::Incomplete)
    );
    let too_long: Vec<u8> = vec![b'A'; PROXY_V1_MAX_LEN + 5];
    let mut too_long_line: Vec<u8> = b"PROXY ".to_vec();
    too_long_line.extend_from_slice(&too_long);
    assert_eq!(
        ProxyProtocolParser::parse_v1(&too_long_line),
        Err(ProxyProtocolError::LineTooLong)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 80 443\n"),
        Err(ProxyProtocolError::InvalidSignature)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY UDP4 1.1.1.1 2.2.2.2 80 443\r\n"),
        Err(ProxyProtocolError::InvalidAddressFamily)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 80\r\n"),
        Err(ProxyProtocolError::InvalidLength)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 80 443 extra\r\n"),
        Err(ProxyProtocolError::InvalidLength)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 999.1.1.1 2.2.2.2 80 443\r\n"),
        Err(ProxyProtocolError::InvalidAddress)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 999.2.2.2 80 443\r\n"),
        Err(ProxyProtocolError::InvalidAddress)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP6 ::1 bad_ipv6 80 443\r\n"),
        Err(ProxyProtocolError::InvalidAddress)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 0080 443\r\n"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 70000 443\r\n"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 80 99999\r\n"),
        Err(ProxyProtocolError::InvalidPort)
    );
}

#[test]
fn test_proxy_v2_ipv4_ipv6_unix_local_tlvs_crc32c_and_errors() {
    let mut ipv4_addr: Vec<u8> = Vec::new();
    ipv4_addr.extend_from_slice(&[198, 51, 100, 7, 203, 0, 113, 9]);
    ipv4_addr.extend_from_slice(&54321u16.to_be_bytes());
    ipv4_addr.extend_from_slice(&443u16.to_be_bytes());

    let mut ssl_payload: Vec<u8> = Vec::new();
    ssl_payload.push(0x07);
    ssl_payload.extend_from_slice(&0u32.to_be_bytes());
    ssl_payload.push(PP2_SUBTYPE_SSL_VERSION);
    ssl_payload.extend_from_slice(&7u16.to_be_bytes());
    ssl_payload.extend_from_slice(b"TLSv1.3");
    ssl_payload.push(PP2_SUBTYPE_SSL_CN);
    ssl_payload.extend_from_slice(&11u16.to_be_bytes());
    ssl_payload.extend_from_slice(b"client.test");
    ssl_payload.push(PP2_SUBTYPE_SSL_CIPHER);
    ssl_payload.extend_from_slice(&15u16.to_be_bytes());
    ssl_payload.extend_from_slice(b"TLS_AES_256_GCM");
    ssl_payload.push(0x2F);
    ssl_payload.extend_from_slice(&1u16.to_be_bytes());
    ssl_payload.push(0xAA);

    let frame: Vec<u8> = build_v2_frame(
        0x21,
        0x11,
        &ipv4_addr,
        &[
            (PP2_TYPE_ALPN, b"h2"),
            (PP2_TYPE_AUTHORITY, b"api.example.com"),
            (PP2_TYPE_NETNS, b"/var/run/netns/edge"),
            (PP2_TYPE_NOOP, &[0u8; 3]),
            (PP2_TYPE_SSL, &ssl_payload),
            (0xEE, b"custom"),
        ],
        true,
    );
    let (hdr, consumed): (ProxyHeader, usize) = ProxyProtocolParser::parse(&frame, true).unwrap();
    assert_eq!(consumed, frame.len());
    assert_eq!(hdr.get_version(), ProxyVersion::V2);
    assert_eq!(hdr.get_command(), ProxyCommand::Proxy);
    assert_eq!(hdr.get_family(), ProxyAddressFamily::Inet);
    assert_eq!(hdr.get_transport(), ProxyTransport::Stream);
    assert_eq!(
        hdr.try_get_source_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    );
    assert_eq!(
        hdr.try_get_destination_ip(),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
    );
    assert_eq!(hdr.try_get_source_port(), Some(54321));
    assert_eq!(hdr.try_get_destination_port(), Some(443));
    assert_eq!(hdr.try_get_alpn().as_deref(), Some(b"h2".as_slice()));
    assert_eq!(hdr.try_get_authority().as_deref(), Some("api.example.com"));
    assert_eq!(hdr.try_get_netns().as_deref(), Some("/var/run/netns/edge"));
    assert!(hdr.get_crc32c_verified());
    assert_eq!(hdr.get_tlvs().len(), 7);
    let ssl: &ProxySslInfo = hdr.try_get_ssl().as_ref().unwrap();
    assert_eq!(ssl.get_client_flags(), 0x07);
    assert_eq!(ssl.get_verify(), 0);
    assert_eq!(ssl.try_get_version().as_deref(), Some("TLSv1.3"));
    assert_eq!(ssl.try_get_common_name().as_deref(), Some("client.test"));
    assert_eq!(ssl.try_get_cipher().as_deref(), Some("TLS_AES_256_GCM"));

    let mut bad_crc: Vec<u8> = frame.clone();
    let last_idx: usize = bad_crc.len() - 1;
    bad_crc[last_idx] ^= 0xFF;
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_crc, true),
        Err(ProxyProtocolError::Crc32cMismatch)
    );
    let (hdr_unchecked, _): (ProxyHeader, usize) =
        ProxyProtocolParser::parse_v2(&bad_crc, false).unwrap();
    assert!(!hdr_unchecked.get_crc32c_verified());

    let mut ipv6_addr: Vec<u8> = Vec::new();
    ipv6_addr.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    ipv6_addr.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
    ipv6_addr.extend_from_slice(&12345u16.to_be_bytes());
    ipv6_addr.extend_from_slice(&443u16.to_be_bytes());
    let frame6: Vec<u8> = build_v2_frame(0x21, 0x22, &ipv6_addr, &[], false);
    let (hdr6, _): (ProxyHeader, usize) = ProxyProtocolParser::parse_v2(&frame6, true).unwrap();
    assert_eq!(hdr6.get_family(), ProxyAddressFamily::Inet6);
    assert_eq!(hdr6.get_transport(), ProxyTransport::Dgram);
    assert_eq!(hdr6.try_get_source_port(), Some(12345));

    let mut unix_addr: Vec<u8> = vec![0u8; PROXY_V2_UNIX_ADDR_LEN];
    unix_addr[..11].copy_from_slice(b"/run/a.sock");
    unix_addr[108..119].copy_from_slice(b"/run/b.sock");
    let frame_unix: Vec<u8> = build_v2_frame(0x21, 0x31, &unix_addr, &[], false);
    let (hdr_unix, _): (ProxyHeader, usize) =
        ProxyProtocolParser::parse_v2(&frame_unix, true).unwrap();
    assert_eq!(hdr_unix.get_family(), ProxyAddressFamily::Unix);
    assert_eq!(
        hdr_unix.try_get_unix_source().as_deref(),
        Some("/run/a.sock")
    );
    assert_eq!(
        hdr_unix.try_get_unix_destination().as_deref(),
        Some("/run/b.sock")
    );

    let frame_local: Vec<u8> = build_v2_frame(0x20, 0x00, &[], &[], false);
    let (hdr_local, _): (ProxyHeader, usize) =
        ProxyProtocolParser::parse_v2(&frame_local, true).unwrap();
    assert_eq!(hdr_local.get_command(), ProxyCommand::Local);
    assert_eq!(hdr_local.get_family(), ProxyAddressFamily::Unspec);
    assert_eq!(hdr_local.get_transport(), ProxyTransport::Unspec);

    assert_eq!(
        ProxyProtocolParser::parse_v2(&[0x0D, 0x0A], true),
        Err(ProxyProtocolError::Incomplete)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v2(&[0u8; 16], true),
        Err(ProxyProtocolError::InvalidSignature)
    );
    let bad_ver: Vec<u8> = build_v2_frame(0x11, 0x11, &ipv4_addr, &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_ver, true),
        Err(ProxyProtocolError::InvalidVersion)
    );
    let bad_cmd: Vec<u8> = build_v2_frame(0x22, 0x11, &ipv4_addr, &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_cmd, true),
        Err(ProxyProtocolError::InvalidCommand)
    );
    let bad_fam: Vec<u8> = build_v2_frame(0x21, 0x41, &[], &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_fam, true),
        Err(ProxyProtocolError::InvalidAddressFamily)
    );
    let bad_proto: Vec<u8> = build_v2_frame(0x21, 0x13, &ipv4_addr, &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_proto, true),
        Err(ProxyProtocolError::InvalidAddressFamily)
    );
    let short_addr: Vec<u8> = build_v2_frame(0x21, 0x11, &[1, 2, 3], &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&short_addr, true),
        Err(ProxyProtocolError::InvalidLength)
    );
    let trunc_frame: &[u8] = &frame[..frame.len() - 2];
    assert_eq!(
        ProxyProtocolParser::parse_v2(trunc_frame, true),
        Err(ProxyProtocolError::Incomplete)
    );
    let mut bad_tlv_hdr: Vec<u8> = build_v2_frame(0x21, 0x11, &ipv4_addr, &[], false);
    bad_tlv_hdr[14..16].copy_from_slice(&14u16.to_be_bytes());
    bad_tlv_hdr.extend_from_slice(&[0x01, 0x00]);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_tlv_hdr, true),
        Err(ProxyProtocolError::InvalidTlv)
    );
    let mut bad_tlv_len: Vec<u8> = build_v2_frame(0x21, 0x11, &ipv4_addr, &[], false);
    bad_tlv_len[14..16].copy_from_slice(&16u16.to_be_bytes());
    bad_tlv_len.extend_from_slice(&[0x01, 0x00, 0x05, 0xAA]);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_tlv_len, true),
        Err(ProxyProtocolError::InvalidTlv)
    );
    let bad_crc_len: Vec<u8> =
        build_v2_frame(0x21, 0x11, &ipv4_addr, &[(PP2_TYPE_CRC32C, &[1, 2])], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_crc_len, true),
        Err(ProxyProtocolError::InvalidTlv)
    );
    let bad_ssl_short: Vec<u8> =
        build_v2_frame(0x21, 0x11, &ipv4_addr, &[(PP2_TYPE_SSL, &[1, 2, 3])], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_ssl_short, true),
        Err(ProxyProtocolError::InvalidTlv)
    );
    let bad_ssl_sub: Vec<u8> = build_v2_frame(
        0x21,
        0x11,
        &ipv4_addr,
        &[(PP2_TYPE_SSL, &[0x01, 0, 0, 0, 0, 0x21, 0x00])],
        false,
    );
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_ssl_sub, true),
        Err(ProxyProtocolError::InvalidTlv)
    );
    let bad_ssl_sub_len: Vec<u8> = build_v2_frame(
        0x21,
        0x11,
        &ipv4_addr,
        &[(PP2_TYPE_SSL, &[0x01, 0, 0, 0, 0, 0x21, 0x00, 0x09, 0x41])],
        false,
    );
    assert_eq!(
        ProxyProtocolParser::parse_v2(&bad_ssl_sub_len, true),
        Err(ProxyProtocolError::InvalidTlv)
    );
    assert_eq!(
        ProxyProtocolParser::parse(b"NO", true),
        Err(ProxyProtocolError::InvalidSignature)
    );
}

#[test]
fn test_cidr_table_and_ipv4_mapped_canonicalization() {
    let v4_net: ProxyCidrNet = ProxyCidrNet::parse("10.0.0.0/8").unwrap();
    let v4_bare: ProxyCidrNet = ProxyCidrNet::parse("127.0.0.1").unwrap();
    let v4_zero: ProxyCidrNet = ProxyCidrNet::parse("0.0.0.0/0").unwrap();
    let v6_net: ProxyCidrNet = ProxyCidrNet::parse("2001:db8::/32").unwrap();
    let v6_bare: ProxyCidrNet = ProxyCidrNet::parse("::1").unwrap();
    let v6_zero: ProxyCidrNet = ProxyCidrNet::parse("::/0").unwrap();
    assert_eq!(v4_net.get_prefix_len(), 8);
    assert_eq!(v4_bare.get_prefix_len(), 32);
    assert_eq!(v6_net.get_prefix_len(), 32);
    assert_eq!(v6_bare.get_prefix_len(), 128);
    assert!(v4_zero.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(v6_zero.contains(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))));

    let mapped: IpAddr = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0005));
    assert_eq!(
        ProxyCidrNet::canonicalize_ip(mapped),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))
    );
    assert!(v4_net.contains(mapped));
    assert!(!v4_net.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert!(!v4_net.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(v6_net.contains(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1))));
    assert!(!v6_net.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let table: ProxyCidrTable = ProxyCidrTable::from_nets(&[v4_net, v6_net]);
    assert!(!table.is_empty());
    assert_eq!(table.len(), 2);
    assert!(table.contains(mapped));
    assert!(table.contains(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1))));
    assert!(!table.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(!table.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    assert!(ProxyCidrNet::parse("").is_err());
    assert!(ProxyCidrNet::parse("10.0.0.1/33").is_err());
    assert!(ProxyCidrNet::parse("::1/129").is_err());
    assert!(ProxyCidrNet::parse("10.0.0.1/abc").is_err());
    assert!(ProxyCidrNet::parse("not-an-ip/24").is_err());
    assert!(
        ProxyCidrNet::parse("::ffff:10.0.0.1/104")
            .unwrap()
            .contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
    );
}

#[test]
fn test_engine_resolution_trusted_untrusted_and_strict_modes() {
    let config: ProxyProtocolConfig = ProxyProtocolConfig::default()
        .with_trusted_proxies(["10.0.0.0/8", "127.0.0.1/32"])
        .unwrap()
        .with_max_trusted_hops(3)
        .with_proxy_header_name("X-Proxy-Protocol")
        .with_verify_crc32c(true);
    let engine: ProxyProtocolEngine = ProxyProtocolEngine::new(config);
    let trusted_peer: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let untrusted_peer: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

    let mut req_v1: Request = Request::default();
    set_req_header(
        &mut req_v1,
        "x-proxy-protocol",
        "PROXY TCP4 203.0.113.5 10.0.0.1 40000 443\r\n",
    );
    let info_v1: ProxyClientInfo = engine
        .resolve_request(Some(trusted_peer), &req_v1)
        .unwrap()
        .unwrap();
    assert_eq!(
        info_v1.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
    );
    assert_eq!(info_v1.try_get_client_port(), Some(40000));
    assert_eq!(info_v1.get_source(), ProxySource::ProxyProtocolV1);
    assert!(info_v1.get_verified_by_trusted_proxy());

    let mut v2_addr: Vec<u8> = Vec::new();
    v2_addr.extend_from_slice(&[203, 0, 113, 77, 10, 0, 0, 1]);
    v2_addr.extend_from_slice(&51234u16.to_be_bytes());
    v2_addr.extend_from_slice(&443u16.to_be_bytes());
    let v2_frame: Vec<u8> = build_v2_frame(
        0x21,
        0x11,
        &v2_addr,
        &[(PP2_TYPE_AUTHORITY, b"edge.example.com")],
        true,
    );
    let mut req_v2: Request = Request::default();
    set_req_header(&mut req_v2, "x-proxy-protocol", &encode_hex(&v2_frame));
    let info_v2: ProxyClientInfo = engine
        .resolve_request(Some(trusted_peer), &req_v2)
        .unwrap()
        .unwrap();
    assert_eq!(
        info_v2.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))
    );
    assert_eq!(info_v2.try_get_client_port(), Some(51234));
    assert_eq!(
        info_v2.try_get_authority().as_deref(),
        Some("edge.example.com")
    );
    assert_eq!(info_v2.get_source(), ProxySource::ProxyProtocolV2);

    let mut req_fwd: Request = Request::default();
    set_req_header(
        &mut req_fwd,
        FORWARDED,
        "for=\"[2001:db8::55]:4444\";proto=https;host=app.example.com, for=10.1.2.3",
    );
    let info_fwd: ProxyClientInfo = engine
        .resolve_request(Some(trusted_peer), &req_fwd)
        .unwrap()
        .unwrap();
    assert_eq!(
        info_fwd.get_client_ip(),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55))
    );
    assert_eq!(info_fwd.try_get_client_port(), Some(4444));
    assert_eq!(info_fwd.try_get_scheme().as_deref(), Some("https"));
    assert_eq!(
        info_fwd.try_get_authority().as_deref(),
        Some("app.example.com")
    );
    assert_eq!(info_fwd.get_source(), ProxySource::Forwarded);

    let mut req_xff: Request = Request::default();
    set_req_header(
        &mut req_xff,
        X_FORWARDED_FOR,
        "198.51.100.1, 203.0.113.8, 10.2.3.4",
    );
    set_req_header(&mut req_xff, "x-forwarded-proto", "https");
    set_req_header(&mut req_xff, "x-forwarded-host", "shop.example.com");
    let info_xff: ProxyClientInfo = engine
        .resolve_request(Some(trusted_peer), &req_xff)
        .unwrap()
        .unwrap();
    assert_eq!(
        info_xff.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))
    );
    assert_eq!(info_xff.try_get_scheme().as_deref(), Some("https"));
    assert_eq!(
        info_xff.try_get_authority().as_deref(),
        Some("shop.example.com")
    );
    assert_eq!(info_xff.get_source(), ProxySource::XForwardedFor);

    let mut req_xri: Request = Request::default();
    set_req_header(&mut req_xri, X_REAL_IP, "203.0.113.44");
    let info_xri: ProxyClientInfo = engine
        .resolve_request(Some(trusted_peer), &req_xri)
        .unwrap()
        .unwrap();
    assert_eq!(
        info_xri.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))
    );
    assert_eq!(info_xri.get_source(), ProxySource::XRealIp);

    let info_untrusted: ProxyClientInfo = engine
        .resolve_request(Some(untrusted_peer), &req_xff)
        .unwrap()
        .unwrap();
    assert_eq!(info_untrusted.get_client_ip(), untrusted_peer);
    assert_eq!(info_untrusted.get_source(), ProxySource::Peer);
    assert!(!info_untrusted.get_verified_by_trusted_proxy());

    let snap: ProxyProtocolMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_v1_parsed(), 1);
    assert_eq!(snap.get_v2_parsed(), 1);
    assert_eq!(snap.get_forwarded_resolved(), 3);
    assert_eq!(snap.get_untrusted_ignored(), 1);

    let strict_engine: ProxyProtocolEngine = ProxyProtocolEngine::new(
        ProxyProtocolConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .unwrap()
            .with_proxy_header_name("x-proxy-protocol")
            .with_strict_malformed(true)
            .with_strict_untrusted(true),
    );
    let mut bad_req: Request = Request::default();
    set_req_header(&mut bad_req, "x-proxy-protocol", "NOT_VALID_HEX_OR_V1!");
    assert!(
        strict_engine
            .resolve_request(Some(trusted_peer), &bad_req)
            .is_err()
    );
    assert!(
        strict_engine
            .resolve_request(Some(untrusted_peer), &req_xff)
            .is_err()
    );
    assert_eq!(strict_engine.metrics().get_rejected_malformed(), 1);
    assert_eq!(strict_engine.metrics().get_untrusted_ignored(), 1);
}

#[test]
fn test_display_formatting_for_sources_and_errors() {
    assert_eq!(ProxySource::Peer.to_string(), "peer");
    assert_eq!(ProxySource::ProxyProtocolV1.to_string(), "proxy_v1");
    assert_eq!(ProxySource::ProxyProtocolV2.to_string(), "proxy_v2");
    assert_eq!(ProxySource::Forwarded.to_string(), "forwarded");
    assert_eq!(ProxySource::XForwardedFor.to_string(), "x_forwarded_for");
    assert_eq!(ProxySource::XRealIp.to_string(), "x_real_ip");
    let errors: [ProxyProtocolError; 12] = [
        ProxyProtocolError::Incomplete,
        ProxyProtocolError::InvalidSignature,
        ProxyProtocolError::InvalidVersion,
        ProxyProtocolError::InvalidCommand,
        ProxyProtocolError::InvalidAddressFamily,
        ProxyProtocolError::InvalidAddress,
        ProxyProtocolError::InvalidPort,
        ProxyProtocolError::InvalidLength,
        ProxyProtocolError::InvalidTlv,
        ProxyProtocolError::Crc32cMismatch,
        ProxyProtocolError::LineTooLong,
        ProxyProtocolError::InvalidCidr("bad".to_owned()),
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
}

#[hyperlane::tokio::test(crate = "hyperlane::tokio")]
async fn test_hook_sync_fast_path_and_strict_wire_rejection() {
    let (mut stream, mut client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx: Context = Context::default();
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let hook: ProxyProtocolHook = ProxyProtocolHook::new(&mut stream, &mut ctx).await;
    assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Continue);

    let local_slot: OnceLock<ProxyProtocolPlugin> = OnceLock::new();
    let plugin: &ProxyProtocolPlugin = ProxyProtocolPlugin::init_in(
        &local_slot,
        ProxyProtocolConfig::default()
            .with_trusted_proxies(["127.0.0.1/32"])
            .unwrap()
            .with_proxy_header_name("x-proxy-protocol")
            .with_strict_malformed(true),
    );
    assert!(plugin.get_engine().get_config().get_strict_malformed());

    let _: &ProxyProtocolPlugin = ProxyProtocolPlugin::init(
        ProxyProtocolConfig::default()
            .with_trusted_proxies(["127.0.0.1/32"])
            .unwrap()
            .with_proxy_header_name("x-proxy-protocol")
            .with_strict_malformed(true),
    );
    assert!(ProxyProtocolPlugin::metrics().is_some());

    let mut ok_ctx: Context = Context::default();
    set_req_header(ok_ctx.get_mut_request(), X_FORWARDED_FOR, "198.51.100.25");
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let attached: ProxyClientInfo = ProxyProtocolPlugin::client_info_from_context(&ok_ctx).unwrap();
    assert_eq!(
        attached.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 25))
    );

    let mut bad_ctx: Context = Context::default();
    bad_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get);
    set_req_header(bad_ctx.get_mut_request(), "x-proxy-protocol", "garbage");
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut bad_ctx),
        None
    );
    let reject_hook: ProxyProtocolHook = ProxyProtocolHook::new(&mut stream, &mut bad_ctx).await;
    assert_eq!(
        reject_hook.handle(&mut stream, &mut bad_ctx).await,
        Status::Reject
    );
    let mut wire_buf: [u8; 256] = [0u8; 256];
    let n: usize = client.read(&mut wire_buf).await.unwrap();
    let wire_str: &str = from_utf8(&wire_buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));

    let mut no_peer_stream: Stream =
        Stream::from_transport(NoPeerTransport, RequestConfig::default(), false);
    let mut h2_ctx: Context = Context::default();
    h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head);
    set_req_header(h2_ctx.get_mut_request(), "x-proxy-protocol", "garbage");
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut no_peer_stream, &mut h2_ctx),
        Some(Status::Continue)
    );
    let h2_hook: ProxyProtocolHook = ProxyProtocolHook::new(&mut no_peer_stream, &mut h2_ctx).await;
    assert_eq!(
        h2_hook.handle(&mut no_peer_stream, &mut h2_ctx).await,
        Status::Continue
    );

    let mut reuse_ctx: Context = Context::default();
    set_req_header(
        reuse_ctx.get_mut_request(),
        X_FORWARDED_FOR,
        "198.51.100.10",
    );
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut reuse_ctx),
        Some(Status::Continue)
    );
    set_req_header(
        reuse_ctx.get_mut_request(),
        X_FORWARDED_FOR,
        "198.51.100.11",
    );
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut reuse_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ProxyProtocolPlugin::client_info_from_context(&reuse_ctx)
            .unwrap()
            .get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))
    );
    let shared_wrong: ArcAnySendSync = Arc::new(42u32);
    let _keep: ArcAnySendSync = Arc::clone(&shared_wrong);
    reuse_ctx
        .get_mut_attributes()
        .insert(ATTR_PROXY_CLIENT_INFO.to_owned(), shared_wrong);
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut reuse_ctx),
        Some(Status::Continue)
    );
    reuse_ctx
        .get_mut_attributes()
        .insert(ATTR_PROXY_CLIENT_INFO.to_owned(), Arc::new(99u32));
    assert_eq!(
        ProxyProtocolHook::try_handle_sync(&mut stream, &mut reuse_ctx),
        Some(Status::Continue)
    );

    let mut direct_ok_ctx: Context = Context::default();
    set_req_header(direct_ok_ctx.get_mut_request(), X_REAL_IP, "198.51.100.50");
    let direct_ok_hook: ProxyProtocolHook =
        ProxyProtocolHook::new(&mut stream, &mut direct_ok_ctx).await;
    assert_eq!(
        direct_ok_hook.handle(&mut stream, &mut direct_ok_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ProxyProtocolPlugin::client_info_from_context(&direct_ok_ctx)
            .unwrap()
            .get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50))
    );

    let mut direct_bad_ctx: Context = Context::default();
    direct_bad_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head);
    set_req_header(direct_bad_ctx.get_mut_request(), "x-proxy-protocol", "bad");
    let direct_bad_hook: ProxyProtocolHook =
        ProxyProtocolHook::new(&mut stream, &mut direct_bad_ctx).await;
    assert_eq!(
        direct_bad_hook
            .handle(&mut stream, &mut direct_bad_ctx)
            .await,
        Status::Reject
    );
    let mut head_wire: [u8; 256] = [0u8; 256];
    let head_n: usize = client.read(&mut head_wire).await.unwrap();
    assert!(head_n > 0);
}

#[hyperlane::tokio::test(crate = "hyperlane::tokio")]
async fn test_proxy_protocol_edge_branches_full_coverage() {
    assert_eq!(
        ProxyProtocolParser::parse(b"", true),
        Err(ProxyProtocolError::Incomplete)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"GET"),
        Err(ProxyProtocolError::InvalidSignature)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY \n"),
        Err(ProxyProtocolError::InvalidSignature)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4\r\n"),
        Err(ProxyProtocolError::InvalidLength)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY UNKNOWNx\r\n"),
        Err(ProxyProtocolError::InvalidLength)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 80 443 a b\r\n"),
        Err(ProxyProtocolError::InvalidLength)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2  443\r\n"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 123456 443\r\n"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 12a 443\r\n"),
        Err(ProxyProtocolError::InvalidPort)
    );
    let (zero_port_hdr, _): (ProxyHeader, usize) =
        ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.1.1.1 2.2.2.2 0 443\r\n").unwrap();
    assert_eq!(zero_port_hdr.try_get_source_port(), Some(0));

    assert_eq!(
        ProxyProtocolParser::parse_v2(b"BAD", true),
        Err(ProxyProtocolError::InvalidSignature)
    );
    let mut sig_only_13: Vec<u8> = PROXY_V2_SIGNATURE.to_vec();
    sig_only_13.push(0x21);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&sig_only_13, true),
        Err(ProxyProtocolError::Incomplete)
    );
    let short_v6: Vec<u8> = build_v2_frame(0x21, 0x21, &[0u8; 10], &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&short_v6, true),
        Err(ProxyProtocolError::InvalidLength)
    );
    let short_unix: Vec<u8> = build_v2_frame(0x21, 0x31, &[0u8; 10], &[], false);
    assert_eq!(
        ProxyProtocolParser::parse_v2(&short_unix, true),
        Err(ProxyProtocolError::InvalidLength)
    );
    let empty_unix: Vec<u8> =
        build_v2_frame(0x21, 0x31, &[0u8; PROXY_V2_UNIX_ADDR_LEN], &[], false);
    let (empty_unix_hdr, _): (ProxyHeader, usize) =
        ProxyProtocolParser::parse_v2(&empty_unix, true).unwrap();
    assert_eq!(empty_unix_hdr.try_get_unix_source().as_deref(), None);

    assert!(ProxyCidrTable::default().is_empty());
    let mapped_zero: ProxyCidrNet = ProxyCidrNet::parse("::ffff:0.0.0.0/96").unwrap();
    assert_eq!(mapped_zero.get_prefix_len(), 0);
    assert!(mapped_zero.contains(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))));

    let trusted_peer: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let untrusted_peer: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

    let disabled_engine: ProxyProtocolEngine = ProxyProtocolEngine::new(
        ProxyProtocolConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .unwrap()
            .with_trust_forwarded(false)
            .with_trust_x_forwarded_for(false)
            .with_trust_x_real_ip(false)
            .with_proxy_header_name("x-proxy-protocol")
            .with_strict_malformed(false),
    );
    assert!(disabled_engine.parse_raw_header(b"BAD").is_err());

    let mut multi_req: Request = Request::default();
    set_req_header(&mut multi_req, "x-proxy-protocol", "PROXY UNKNOWN\r\n");
    set_req_header(&mut multi_req, FORWARDED, "for=203.0.113.1");
    set_req_header(&mut multi_req, X_FORWARDED_FOR, "203.0.113.2");
    set_req_header(&mut multi_req, X_REAL_IP, "203.0.113.3");
    let peer_fallback: ProxyClientInfo = disabled_engine
        .resolve_request(Some(trusted_peer), &multi_req)
        .unwrap()
        .unwrap();
    assert_eq!(peer_fallback.get_source(), ProxySource::Peer);
    let mut non_strict_bad: Request = Request::default();
    set_req_header(&mut non_strict_bad, "x-proxy-protocol", "abc");
    let _: Option<ProxyClientInfo> = disabled_engine
        .resolve_request(Some(trusted_peer), &non_strict_bad)
        .unwrap();
    let mut non_strict_empty: Request = Request::default();
    set_req_header(&mut non_strict_empty, "x-proxy-protocol", "");
    let _: Option<ProxyClientInfo> = disabled_engine
        .resolve_request(Some(trusted_peer), &non_strict_empty)
        .unwrap();
    let mut non_strict_huge: Request = Request::default();
    set_req_header(
        &mut non_strict_huge,
        "x-proxy-protocol",
        &"aa".repeat(MAX_HEX_PROXY_HEADER_BYTES + 2),
    );
    let _: Option<ProxyClientInfo> = disabled_engine
        .resolve_request(Some(trusted_peer), &non_strict_huge)
        .unwrap();
    let mut non_strict_bad_lo: Request = Request::default();
    set_req_header(&mut non_strict_bad_lo, "x-proxy-protocol", "aZ");
    let _: Option<ProxyClientInfo> = disabled_engine
        .resolve_request(Some(trusted_peer), &non_strict_bad_lo)
        .unwrap();
    let mut v1_no_crlf: Request = Request::default();
    set_req_header(
        &mut v1_no_crlf,
        "x-proxy-protocol",
        "PROXY TCP4 203.0.113.9 10.0.0.1 5555 443",
    );
    let v1_no_crlf_info: ProxyClientInfo = disabled_engine
        .resolve_request(Some(trusted_peer), &v1_no_crlf)
        .unwrap()
        .unwrap();
    assert_eq!(
        v1_no_crlf_info.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
    );
    let mut v1_too_long_hdr: Request = Request::default();
    set_req_header(
        &mut v1_too_long_hdr,
        "x-proxy-protocol",
        &format!("PROXY {}", "A".repeat(PROXY_V1_MAX_LEN)),
    );
    let _: Option<ProxyClientInfo> = disabled_engine
        .resolve_request(Some(trusted_peer), &v1_too_long_hdr)
        .unwrap();
    let untrusted_has_proxy: ProxyClientInfo = disabled_engine
        .resolve_request(Some(untrusted_peer), &v1_no_crlf)
        .unwrap()
        .unwrap();
    assert_eq!(untrusted_has_proxy.get_source(), ProxySource::Peer);
    let empty_req: Request = Request::default();
    let untrusted_clean: ProxyClientInfo = disabled_engine
        .resolve_request(Some(untrusted_peer), &empty_req)
        .unwrap()
        .unwrap();
    assert_eq!(untrusted_clean.get_source(), ProxySource::Peer);
    assert_eq!(
        disabled_engine.resolve_request(None, &empty_req).unwrap(),
        None
    );

    let hop_engine: ProxyProtocolEngine = ProxyProtocolEngine::new(
        ProxyProtocolConfig::default()
            .with_trusted_proxies(["10.0.0.0/8"])
            .unwrap()
            .with_max_trusted_hops(2)
            .with_strict_untrusted(true),
    );
    let mut fwd_all_trusted: Request = Request::default();
    set_req_header(
        &mut fwd_all_trusted,
        FORWARDED,
        "garbage_no_eq;proto=;host=, for=10.0.0.2",
    );
    let fwd_info1: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &fwd_all_trusted)
        .unwrap()
        .unwrap();
    assert_eq!(
        fwd_info1.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    );

    let mut fwd_hop_cap: Request = Request::default();
    set_req_header(
        &mut fwd_hop_cap,
        FORWARDED,
        "for=10.0.0.5, for=\"[::1]\", for=10.0.0.4, for=10.0.0.3",
    );
    let fwd_info2: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &fwd_hop_cap)
        .unwrap()
        .unwrap();
    assert_eq!(
        fwd_info2.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))
    );

    let mut fwd_bracket_cases: Request = Request::default();
    set_req_header(
        &mut fwd_bracket_cases,
        FORWARDED,
        "for=\"198.51.100.7:8080\", for=\"[::1]bad\", for=\"\"",
    );
    let fwd_info3: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &fwd_bracket_cases)
        .unwrap()
        .unwrap();
    assert_eq!(
        fwd_info3.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
    );
    assert_eq!(fwd_info3.try_get_client_port(), Some(8080));

    let mut invalid_xff_and_xri: Request = Request::default();
    set_req_header(&mut invalid_xff_and_xri, X_FORWARDED_FOR, "not_an_ip");
    set_req_header(&mut invalid_xff_and_xri, X_REAL_IP, "also_bad");
    let invalid_fallback: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &invalid_xff_and_xri)
        .unwrap()
        .unwrap();
    assert_eq!(invalid_fallback.get_source(), ProxySource::Peer);

    let mut fwd_ipv6_bare: Request = Request::default();
    set_req_header(&mut fwd_ipv6_bare, FORWARDED, "for=\"[2001:db8::9]\"");
    let fwd_info4: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &fwd_ipv6_bare)
        .unwrap()
        .unwrap();
    assert_eq!(fwd_info4.try_get_client_port(), None);

    let mut xff_multi: Request = Request::default();
    let mut xff_vals: VecDeque<String> = VecDeque::new();
    xff_vals.push_back("198.51.100.1".to_owned());
    xff_vals.push_back("10.0.0.2, not_an_ip".to_owned());
    xff_multi
        .get_mut_headers()
        .insert(X_FORWARDED_FOR.to_owned(), xff_vals);
    let xff_info: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &xff_multi)
        .unwrap()
        .unwrap();
    assert_eq!(
        xff_info.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))
    );

    let mut xff_all_trusted: Request = Request::default();
    let mut xff_vals2: VecDeque<String> = VecDeque::new();
    xff_vals2.push_back("10.0.0.3".to_owned());
    xff_vals2.push_back("10.0.0.2".to_owned());
    xff_all_trusted
        .get_mut_headers()
        .insert(X_FORWARDED_FOR.to_owned(), xff_vals2);
    let xff_info2: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &xff_all_trusted)
        .unwrap()
        .unwrap();
    assert_eq!(
        xff_info2.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))
    );

    let mut xff_one_trusted: Request = Request::default();
    set_req_header(&mut xff_one_trusted, X_FORWARDED_FOR, "10.0.0.8");
    let xff_info3: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &xff_one_trusted)
        .unwrap()
        .unwrap();
    assert_eq!(
        xff_info3.get_client_ip(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))
    );

    let mut xri_req: Request = Request::default();
    set_req_header(&mut xri_req, X_REAL_IP, "203.0.113.88:9000");
    set_req_header(&mut xri_req, "x-forwarded-proto", "https");
    set_req_header(&mut xri_req, "x-forwarded-host", "xri.example.com");
    let xri_info: ProxyClientInfo = hop_engine
        .resolve_request(Some(trusted_peer), &xri_req)
        .unwrap()
        .unwrap();
    assert_eq!(xri_info.try_get_client_port(), Some(9000));
    assert_eq!(xri_info.try_get_scheme().as_deref(), Some("https"));
    assert_eq!(
        xri_info.try_get_authority().as_deref(),
        Some("xri.example.com")
    );

    assert!(
        hop_engine
            .resolve_request(Some(untrusted_peer), &fwd_ipv6_bare)
            .is_err()
    );
    assert!(
        hop_engine
            .resolve_request(Some(untrusted_peer), &xri_req)
            .is_err()
    );

    let (mut stream_u, mut client_u): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx_u1: Context = Context::default();
    ctx_u1
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get);
    set_req_header(ctx_u1.get_mut_request(), X_FORWARDED_FOR, "1.2.3.4");
    assert_eq!(
        hop_engine.handle_request_sync(&mut stream_u, &mut ctx_u1),
        None
    );
    assert_eq!(
        hop_engine
            .handle_request_async(&mut stream_u, &mut ctx_u1)
            .await,
        Status::Reject
    );
    let mut buf_u: [u8; 256] = [0u8; 256];
    let n_u: usize = client_u.read(&mut buf_u).await.unwrap();
    assert!(
        from_utf8(&buf_u[..n_u])
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );

    let mut ctx_u2: Context = Context::default();
    ctx_u2
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head);
    set_req_header(ctx_u2.get_mut_request(), X_FORWARDED_FOR, "1.2.3.4");
    assert_eq!(
        hop_engine
            .handle_request_async(&mut stream_u, &mut ctx_u2)
            .await,
        Status::Reject
    );
    let n_u2: usize = client_u.read(&mut buf_u).await.unwrap();
    assert!(n_u2 > 0);
}

#[test]
fn test_proxy_protocol_wave10_fast_parsers_and_simd_scan() {
    assert_eq!(parse_ipv4_opt_port_bytes(b"1.2.3"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"a.2.3.4"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"01.2.3.4"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"1234.2.3.4"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"256.2.3.4"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"1.2.3a4"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"1.2.3.4/80"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"10.0.0."), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"123.123"), None);
    assert_eq!(parse_ipv4_opt_port_bytes(b"10.0.0.1."), None);
    assert_eq!(parse_ipv4_strict_bytes(b"10.0.0.1:80"), None);
    assert_eq!(
        parse_ipv4_strict_bytes(b"0.0.0.0"),
        Some(Ipv4Addr::new(0, 0, 0, 0))
    );
    assert_eq!(
        parse_forwarded_ip_port("2001:db8::1"),
        Some((IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()), None))
    );
    assert_eq!(
        parse_forwarded_ip_port("198.51.100.1:443"),
        Some((IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), Some(443)))
    );

    assert_eq!(find_byte_simd(b"0123456789abcdef\nrest", b'\n'), Some(16));
    assert_eq!(find_byte_simd(b"0123456789\nabcdef", b'\n'), Some(10));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b'\n'),
        None
    );

    let mut ctx: Context = Context::default();
    assert!(ProxyProtocolPlugin::client_info_from_context(&ctx).is_none());
    ctx.set_attribute("k1", "1".to_owned());
    ctx.set_attribute("k2", "2".to_owned());
    ctx.set_attribute("k3", "3".to_owned());
    let info: ProxyClientInfo = ProxyClientInfo {
        client_ip: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        client_port: None,
        peer_ip: None,
        scheme: None,
        authority: None,
        source: ProxySource::Peer,
        verified_by_trusted_proxy: false,
    };
    store_client_info(&mut ctx, info.clone());
    store_client_info(&mut ctx, info);
    assert!(ProxyProtocolPlugin::client_info_from_context(&ctx).is_some());
    stage_reject(&mut ctx, PendingRejectKind::Malformed);
    stage_reject(&mut ctx, PendingRejectKind::Untrusted);
    assert_eq!(
        take_staged_reject(&mut ctx),
        Some(PendingRejectKind::Untrusted)
    );
}

#[test]
fn test_proxy_protocol_wave20_full_coverage() {
    let payload: &[u8] = b"0123456789abcdef0123456789abcdef-tail";
    let sw_crc: u32 = !crc32c_update_dispatch(!0u32, payload, false);
    let hw_crc: u32 = !crc32c_update_dispatch(!0u32, payload, true);
    assert_eq!(sw_crc, hw_crc);
    assert_eq!(
        crc32c_update_sw(!0u32, b"abc"),
        crc32c_update_dispatch(!0u32, b"abc", false)
    );
    assert!(parse_ipv4_strict_bytes(b"1234567").is_none());
    assert!(parse_ipv4_strict_bytes(b"123.123").is_none());
    assert!(parse_ipv4_strict_bytes(b"1.12345").is_none());
    assert!(parse_ipv4_strict_bytes(b"12.12.1").is_none());
    assert!(parse_ipv4_strict_bytes(b"1.2.123").is_none());
    assert!(parse_ipv4_strict_bytes(b"1.2.3.4x").is_none());
    let mut p_idx: usize = 0;
    assert!(parse_ipv4_at(b"1", &mut p_idx).is_none());
    p_idx = 0;
    assert!(parse_ipv4_at(b"1x", &mut p_idx).is_none());
    p_idx = 0;
    assert!(parse_ipv4_at(b"1.2", &mut p_idx).is_none());
    p_idx = 0;
    assert!(parse_ipv4_at(b"1.2x", &mut p_idx).is_none());
    p_idx = 0;
    assert!(parse_ipv4_at(b"1.2.3", &mut p_idx).is_none());
    assert!(parse_ipv4_strict_bytes(b"1.2.3").is_none());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.2.3.4\r\n").is_err());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8\r\n").is_err());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 80\r\n").is_err());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443 extra\r\n").is_err());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP4\r\n").is_err());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP4X 1 2 3 4\r\n").is_err());
    assert!(ProxyProtocolParser::parse_v1(b"PROXY TCP6 ::1 ::2 1 2 3 4\r\n").is_err());
    let mut large_ctx: Context = Context::default();
    for idx in 0usize..24usize {
        large_ctx.set_attribute(format!("k{idx}"), idx);
    }
    assert!(ProxyProtocolPlugin::client_info_from_context(&large_ctx).is_none());
    assert!(take_staged_reject(&mut large_ctx).is_none());
    stage_reject(&mut large_ctx, PendingRejectKind::Malformed);
    assert_eq!(
        take_staged_reject(&mut large_ctx),
        Some(PendingRejectKind::Malformed)
    );
    assert!(take_staged_reject(&mut large_ctx).is_none());
    let mut wrong_type_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_PROXY_REJECT_PENDING.to_owned(), Arc::new(1u8));
    stage_reject(&mut wrong_type_ctx, PendingRejectKind::Untrusted);
    assert_eq!(
        take_staged_reject(&mut wrong_type_ctx),
        Some(PendingRejectKind::Untrusted)
    );
    let info: ProxyClientInfo = ProxyClientInfo {
        client_ip: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        client_port: None,
        peer_ip: None,
        scheme: None,
        authority: None,
        source: ProxySource::Peer,
        verified_by_trusted_proxy: false,
    };
    store_client_info(&mut large_ctx, info.clone());
    store_client_info(&mut large_ctx, info);
    assert!(ProxyProtocolPlugin::client_info_from_context(&large_ctx).is_some());
    let mut p_idx: usize = 0;
    assert_eq!(
        parse_strict_port_at(b"", &mut p_idx),
        Err(ProxyProtocolError::InvalidPort)
    );
    let mut p_idx2: usize = 0;
    assert_eq!(
        parse_strict_port_at(b"01 ", &mut p_idx2),
        Err(ProxyProtocolError::InvalidPort)
    );
    for bad_v1 in [
        b"PROXY TCP4 bad\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4x\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4 bad\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8x\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8 bad\r\n".as_slice(),
        b"PROXY TCP4 1.2.3.4 5.6.7.8 80\r\n".as_slice(),
    ] {
        assert!(ProxyProtocolParser::parse_v1(bad_v1).is_err());
    }
    let empty_req: Request = Request::default();
    let sc_empty: ScannedProxyHeaders<'_> =
        scan_proxy_headers(empty_req.get_headers(), None, true, true, true, true);
    assert!(sc_empty.xff.is_none());
    let mut small_req: Request = Request::default();
    set_req_header(&mut small_req, "x-other-9", "v");
    set_req_header(&mut small_req, "x-other-15-char", "v");
    set_req_header(&mut small_req, "x-other-17-chars!", "v");
    set_req_header(&mut small_req, "x-other-16-chars", "v");
    let sc_small: ScannedProxyHeaders<'_> = scan_proxy_headers(
        small_req.get_headers(),
        Some("x-proxy"),
        true,
        true,
        true,
        true,
    );
    assert!(sc_small.forwarded.is_none());
    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        set_req_header(&mut big_req, &format!("x-h-{i}"), "v");
    }
    set_req_header(
        &mut big_req,
        "x-proxy",
        "PROXY TCP4 1.2.3.4 5.6.7.8 80 443\r\n",
    );
    set_req_header(
        &mut big_req,
        FORWARDED,
        "for=203.0.113.1;xxxx=1;yyyyyy=2;zzzzz=3",
    );
    set_req_header(&mut big_req, X_FORWARDED_FOR, "203.0.113.2");
    set_req_header(&mut big_req, X_REAL_IP, "203.0.113.3");
    set_req_header(&mut big_req, "x-forwarded-proto", "https");
    set_req_header(&mut big_req, "x-forwarded-host", "a.example");
    let sc_big: ScannedProxyHeaders<'_> = scan_proxy_headers(
        big_req.get_headers(),
        Some("x-proxy"),
        true,
        true,
        true,
        true,
    );
    assert!(sc_big.raw_proxy.is_some());
    assert!(sc_big.forwarded.is_some());
    assert!(sc_big.xff.is_some());
    assert!(sc_big.x_real_ip.is_some());
    assert_eq!(sc_big.x_forwarded_proto, Some("https"));
    assert_eq!(sc_big.x_forwarded_host, Some("a.example"));
    assert!(parse_forwarded_element("for=203.0.113.1;xxxx=1;yyyyyy=2;zzzzz=3").is_some());
    let cidr_eng: ProxyProtocolEngine = ProxyProtocolEngine::new(
        ProxyProtocolConfig::default()
            .with_trusted_proxies([
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "127.0.0.0/8",
            ])
            .unwrap(),
    );
    let peer4: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(
        cidr_eng
            .resolve_request(peer4, &empty_req)
            .unwrap()
            .is_some()
    );
    let untrusted4: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    assert!(
        cidr_eng
            .resolve_request(untrusted4, &big_req)
            .unwrap()
            .is_some()
    );
    let mut p_zero: usize = 0;
    assert_eq!(parse_strict_port_at(b"0", &mut p_zero), Ok(0));
    let sc_off: ScannedProxyHeaders<'_> =
        scan_proxy_headers(big_req.get_headers(), None, false, false, false, false);
    assert!(sc_off.forwarded.is_none());
    assert!(parse_forwarded_element("for=203.0.113.1;xxx=1").is_some());
    let peer_match: Option<IpAddr> = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(
        cidr_eng
            .resolve_request(peer_match, &big_req)
            .unwrap()
            .is_some()
    );
    let mut bad_fwd_req: Request = Request::default();
    set_req_header(&mut bad_fwd_req, FORWARDED, "for=invalid");
    assert!(
        cidr_eng
            .resolve_request(peer_match, &bad_fwd_req)
            .unwrap()
            .is_some()
    );
    let mut xff_only_req: Request = Request::default();
    set_req_header(&mut xff_only_req, X_FORWARDED_FOR, "203.0.113.9");
    assert!(
        cidr_eng
            .resolve_request(untrusted4, &xff_only_req)
            .unwrap()
            .is_some()
    );
    let mut xrip_only_req: Request = Request::default();
    set_req_header(&mut xrip_only_req, X_REAL_IP, "203.0.113.10");
    assert!(
        cidr_eng
            .resolve_request(untrusted4, &xrip_only_req)
            .unwrap()
            .is_some()
    );
    let mut unrelated_req: Request = Request::default();
    set_req_header(&mut unrelated_req, "user-agent", "bench");
    assert!(
        cidr_eng
            .resolve_request(untrusted4, &unrelated_req)
            .unwrap()
            .is_some()
    );
    assert_eq!(parse_strict_port(b""), Err(ProxyProtocolError::InvalidPort));
    assert_eq!(
        parse_strict_port(b"123456"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(
        parse_strict_port(b"01"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(parse_strict_port(b"0"), Ok(0));
    assert_eq!(
        parse_strict_port(b"1a"),
        Err(ProxyProtocolError::InvalidPort)
    );
    assert_eq!(get_header_back_ref(empty_req.get_headers(), "x-a"), None);
    let mut one_req: Request = Request::default();
    set_req_header(&mut one_req, "x-a", "v1");
    assert_eq!(
        get_header_back_ref(one_req.get_headers(), "x-a"),
        Some("v1")
    );
    assert_eq!(get_header_back_ref(one_req.get_headers(), "x-b"), None);
    let mut v2_no_crc: Vec<u8> = Vec::new();
    v2_no_crc.extend_from_slice(&PROXY_V2_SIGNATURE);
    v2_no_crc.push(0x21);
    v2_no_crc.push(0x11);
    v2_no_crc.extend_from_slice(&16u16.to_be_bytes());
    v2_no_crc.extend_from_slice(&[192, 0, 2, 1, 10, 0, 0, 1]);
    v2_no_crc.extend_from_slice(&1234u16.to_be_bytes());
    v2_no_crc.extend_from_slice(&443u16.to_be_bytes());
    v2_no_crc.push(PP2_TYPE_NOOP);
    v2_no_crc.extend_from_slice(&1u16.to_be_bytes());
    v2_no_crc.push(0);
    let (hdr_no_crc, _): (ProxyHeader, usize) =
        ProxyProtocolParser::parse_v2(&v2_no_crc, true).unwrap();
    assert!(!hdr_no_crc.get_crc32c_verified());
}
