use super::*;

fn shard_test_quic_config() -> Arc<QuicServerConfig> {
    let dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    let tls: TlsConfig = TlsConfig::new(
        dir.join("leaf-chain.pem").to_string_lossy().to_string(),
        dir.join("leaf.key").to_string_lossy().to_string(),
    );
    let tls_cfg: Arc<rustls::ServerConfig> =
        build_server_tls_config(&tls, b"h3", &[&TLS13]).unwrap();
    build_quic_server_config(tls_cfg).unwrap()
}

#[test]
fn create_quic_endpoint_set_v4_v6_and_bind_error_full_coverage() {
    let quic_cfg: Arc<QuicServerConfig> = shard_test_quic_config();
    let rt_single: runtime::Runtime = runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt_single.block_on(async {
        let ep_v4: QuicEndpointSet = create_quic_endpoint_set(
            Arc::clone(&quic_cfg),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        assert_eq!(ep_v4.endpoints.len(), 1);
        assert!(ep_v4.dispatcher.is_none());
        assert!(ep_v4.dispatcher_stop.is_none());
        drop(ep_v4);
        let ep_v6: QuicEndpointSet = create_quic_endpoint_set(
            Arc::clone(&quic_cfg),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        )
        .unwrap();
        assert_eq!(ep_v6.endpoints.len(), 1);
        drop(ep_v6);
        let occupied: net::UdpSocket = net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied_addr: SocketAddr = occupied.local_addr().unwrap();
        assert!(create_quic_endpoint_set(Arc::clone(&quic_cfg), occupied_addr).is_err());
        drop(occupied);
    });
}
