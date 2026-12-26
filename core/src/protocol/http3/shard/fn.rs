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
    let mut ack_cfg: AckFrequencyConfig = AckFrequencyConfig::default();
    ack_cfg
        .ack_eliciting_threshold(VarInt::from_u32(16))
        .max_ack_delay(Some(Duration::from_millis(10)));
    transport.ack_frequency_config(Some(ack_cfg));
    Arc::new(transport)
}

/// Binds one exclusive OS UDP socket and creates a direct high-throughput QUIC [`Endpoint`].
///
/// Binding directly to the OS UDP socket preserves exclusive port ownership (never `SO_REUSEPORT`),
/// enables native OS UDP GRO/GSO batching straight into Quinn's endpoint driver, and avoids
/// intermediate dispatcher thread hops and double packet copies while per-connection QUIC
/// drivers execute concurrently across all Tokio worker threads.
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
    socket.bind(&bind_addr.into()).map_err(ServerError::from)?;
    socket.set_nonblocking(true).map_err(ServerError::from)?;
    let std_udp: net::UdpSocket = net::UdpSocket::from(socket);
    let endpoint: Endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(
            quinn::ServerConfig::with_crypto(quic_config)
                .transport_config(transport_config)
                .clone(),
        ),
        std_udp,
        Arc::new(TokioRuntime),
    )
    .map_err(ServerError::from)?;
    Ok(QuicEndpointSet {
        endpoints: vec![endpoint],
        dispatcher: None,
        dispatcher_stop: None,
    })
}
