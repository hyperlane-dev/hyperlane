use super::*;

/// Builds a tuned Quinn [`TransportConfig`] sized for high-concurrency HTTP/3 workloads.
///
/// # Returns
///
/// - `Arc<TransportConfig>` - Shared transport configuration for the QUIC endpoint.
fn build_quic_transport_config() -> Arc<TransportConfig> {
    let mut transport: TransportConfig = TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(2048));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    transport.stream_receive_window(VarInt::from_u32(1024 * 1024));
    transport.receive_window(VarInt::from_u32(8 * 1024 * 1024));
    transport.send_window(8 * 1024 * 1024);
    transport.send_fairness(false);
    transport.initial_rtt(Duration::from_millis(1));
    transport.mtu_discovery_config(None);
    transport.allow_spin(false);
    transport.datagram_receive_buffer_size(None);
    transport.datagram_send_buffer_size(0);
    transport.ack_frequency_config(None);
    Arc::new(transport)
}

/// Binds one exclusive OS UDP socket and creates a direct high-throughput `quinn-proto` [`H3QuicEndpoint`].
///
/// Binding directly to the OS UDP socket preserves exclusive port ownership (never `SO_REUSEPORT`),
/// enables native OS UDP GRO/GSO batching via `quinn-udp`, and drives `quinn-proto` directly
/// without intermediate `quinn` task hops, mutex locks, or per-datagram `BytesMut` allocations.
///
/// # Arguments
///
/// - `Arc<QuicServerConfig>` - Validated QUIC TLS configuration.
/// - `SocketAddr` - Exclusive UDP bind address.
///
/// # Returns
///
/// - `Result<QuicEndpointSet, Box<ServerError>>` - Ready QUIC endpoint set.
pub(crate) fn create_quic_endpoint_set(
    quic_config: Arc<QuicServerConfig>,
    bind_addr: SocketAddr,
) -> Result<QuicEndpointSet, Box<ServerError>> {
    let transport_config: Arc<TransportConfig> = build_quic_transport_config();
    let domain: Domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket: Socket = Socket::new(domain, Type::DGRAM, None).map_err(ServerError::from)?;
    let _: io::Result<()> = socket.set_recv_buffer_size(QUIC_SHARD_SOCKET_BUF_SIZE);
    let _: io::Result<()> = socket.set_send_buffer_size(QUIC_SHARD_SOCKET_BUF_SIZE);
    let default_ecn: Option<EcnCodepoint> = if bind_addr.is_ipv4() {
        socket
            .set_tos_v4(H3_SOCKET_ECT0_TOS)
            .ok()
            .map(|()| EcnCodepoint::Ect0)
    } else {
        #[cfg(unix)]
        {
            socket
                .set_tclass_v6(H3_SOCKET_ECT0_TOS)
                .ok()
                .map(|()| EcnCodepoint::Ect0)
        }
        #[cfg(not(unix))]
        {
            None
        }
    };
    socket.bind(&bind_addr.into()).map_err(ServerError::from)?;
    socket.set_nonblocking(true).map_err(ServerError::from)?;
    let std_udp: net::UdpSocket = net::UdpSocket::from(socket);
    let local_addr: SocketAddr = std_udp.local_addr().map_err(ServerError::from)?;
    let udp_state: UdpSocketState =
        UdpSocketState::new((&std_udp).into()).map_err(ServerError::from)?;
    let max_gso: usize = udp_state.max_gso_segments().clamp(1, 10);
    let allow_mtud: bool = !udp_state.may_fragment();
    let tokio_udp: UdpSocket = UdpSocket::from_std(std_udp).map_err(ServerError::from)?;
    let mut endpoint_config: EndpointConfig = EndpointConfig::default();
    endpoint_config.grease_quic_bit(false);
    let _: Result<&mut EndpointConfig, _> =
        endpoint_config.max_udp_payload_size(H3_ENDPOINT_MAX_UDP_PAYLOAD);
    let mut server_config: quinn_proto::ServerConfig =
        quinn_proto::ServerConfig::with_crypto(quic_config);
    server_config.transport_config(transport_config);
    let endpoint: Endpoint = Endpoint::new(
        Arc::new(endpoint_config),
        Some(Arc::new(server_config)),
        allow_mtud,
        None,
    );
    Ok(QuicEndpointSet {
        endpoints: vec![H3QuicEndpoint {
            udp: Arc::new(H3SharedUdp {
                socket: tokio_udp,
                udp_state,
                local_addr,
                max_gso,
                default_ecn,
                tx_queue: new_h3_tx_queue(),
            }),
            endpoint,
        }],
        dispatcher: None,
        dispatcher_stop: None,
    })
}
