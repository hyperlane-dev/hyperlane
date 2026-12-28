use super::*;

/// Maps a `ring` random-fill result into rustls's [`GetRandomFailed`] error.
///
/// # Arguments
///
/// - `Result<(), Unspecified>` - Outcome of filling bytes from `ring::rand::SystemRandom`.
///
/// # Returns
///
/// - `Result<(), GetRandomFailed>` - `Ok(())` on success, or `Err(GetRandomFailed)` on failure.
pub(crate) fn map_random_result(result: Result<(), Unspecified>) -> Result<(), GetRandomFailed> {
    match result {
        Ok(()) => Ok(()),
        Err(_) => Err(GetRandomFailed),
    }
}

/// Builds a `ring`-backed rustls [`CryptoProvider`] without invoking deprecated process-default helpers.
///
/// # Returns
///
/// - `CryptoProvider` - Ring-backed TLS cryptographic provider.
pub(crate) fn ring_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: RING_SUPPORTED_SIG_ALGS,
        secure_random: &RingCryptoProvider,
        key_provider: &RingCryptoProvider,
    }
}

/// Assembles a TLS client configuration from parsed root certificates and explicit protocol versions.
///
/// # Arguments
///
/// - `Vec<CertificateDer<'static>>` - The parsed certificate authority entries.
/// - `&[u8]` - The ALPN identifier to advertise.
/// - `&[&'static SupportedProtocolVersion]` - Allowed TLS protocol versions.
///
/// # Returns
///
/// - `Result<ClientConfig, Error>` - The TLS client configuration, or the TLS error.
pub(crate) fn build_tls_client_config_with_versions(
    certificates: Vec<CertificateDer<'static>>,
    alpn: &[u8],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ClientConfig, Error> {
    let mut roots: RootCertStore = RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate)?;
    }
    let mut config: ClientConfig =
        ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
            .with_protocol_versions(versions)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

/// Assembles a TLS client configuration from parsed root certificates.
///
/// # Arguments
///
/// - `Vec<CertificateDer<'static>>` - The parsed certificate authority entries.
/// - `&[u8]` - The ALPN identifier to advertise.
///
/// # Returns
///
/// - `Result<ClientConfig, Error>` - The TLS client configuration, or the TLS error.
fn build_tls_client_config(
    certificates: Vec<CertificateDer<'static>>,
    alpn: &[u8],
) -> Result<ClientConfig, Error> {
    let versions: &[&'static SupportedProtocolVersion] = &[&TLS13, &TLS12];
    build_tls_client_config_with_versions(certificates, alpn, versions)
}

/// Builds the client configuration the secure protocols negotiate with.
///
/// # Arguments
///
/// - `&str` - The path of the certificate authority.
/// - `&[u8]` - The ALPN identifier to advertise.
///
/// # Returns
///
/// - `Result<ClientConfig, String>` - The configuration, or the reason it could
///   not be built.
pub(crate) fn build_client_config(ca_path: &str, alpn: &[u8]) -> Result<ClientConfig, String> {
    let certificates_iter: ReadIter<BufReader<File>, CertificateDer<'static>> =
        match CertificateDer::pem_file_iter(ca_path) {
            Ok(certificates) => certificates,
            Err(error) => return Err(format!("{ERROR_CA_UNREADABLE}: {error}")),
        };
    let mut certificates: Vec<CertificateDer<'static>> = Vec::new();
    for certificate in certificates_iter {
        match certificate {
            Ok(certificate) => certificates.push(certificate),
            Err(error) => return Err(format!("{ERROR_CA_UNREADABLE}: {error}")),
        }
    }
    build_tls_client_config(certificates, alpn)
        .map_err(|error: Error| format!("{ERROR_CA_UNREADABLE}: {error}"))
}

/// Opens a QUIC client endpoint and starts connecting, returning any setup error.
///
/// # Arguments
///
/// - `&str` - The path of the certificate authority.
/// - `SocketAddr` - The resolved peer socket address.
///
/// # Returns
///
/// - `Result<(Endpoint, Connecting), Box<dyn error::Error>>` - The bound endpoint and pending
///   connection, or the setup error.
fn open_quic_connecting_inner(
    ca_path: &str,
    server: SocketAddr,
) -> Result<(Endpoint, Connecting), Box<dyn error::Error>> {
    let crypto: QuicClientConfig =
        QuicClientConfig::try_from(build_client_config(ca_path, ALPN_HTTP3)?)?;
    let bind: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
    let endpoint: Endpoint = Endpoint::client(bind)?;
    let connecting: Connecting = endpoint.connect_with(
        quinn::ClientConfig::new(Arc::new(crypto)),
        server,
        VERIFY_NAME,
    )?;
    Ok((endpoint, connecting))
}

/// Opens a QUIC client endpoint and starts connecting for the HTTP/3 variant.
///
/// # Arguments
///
/// - `&str` - The path of the certificate authority.
/// - `SocketAddr` - The resolved peer socket address.
///
/// # Returns
///
/// - `Result<(Endpoint, Connecting), String>` - The bound endpoint and pending
///   connection, or the reason setup failed.
pub(crate) fn open_quic_connecting(
    ca_path: &str,
    server: SocketAddr,
) -> Result<(Endpoint, Connecting), String> {
    open_quic_connecting_inner(ca_path, server)
        .map_err(|error: Box<dyn error::Error>| error.to_string())
}

/// Opens a plain socket to the server under test.
///
/// # Arguments
///
/// - `&str` - The address of the server.
///
/// # Returns
///
/// - `Result<TcpStream, String>` - The socket, or the reason it could not be
///   opened.
pub(crate) async fn open_plain(address: &str) -> Result<TcpStream, String> {
    let stream: TcpStream = match TcpStream::connect(address).await {
        Ok(stream) => stream,
        Err(error) => return Err(error.to_string()),
    };
    let _: Result<(), io::Error> = stream.set_nodelay(true);
    Ok(stream)
}

/// Opens a TLS session and returns any setup or handshake error.
///
/// # Arguments
///
/// - `&str` - The address of the server.
/// - `&str` - The path of the certificate authority.
/// - `&[u8]` - The ALPN identifier to advertise.
///
/// # Returns
///
/// - `Result<TlsStream<TcpStream>, Box<dyn error::Error>>` - The session, or the error.
async fn open_tls_inner(
    address: &str,
    ca_path: &str,
    alpn: &[u8],
) -> Result<TlsStream<TcpStream>, Box<dyn error::Error>> {
    let config: ClientConfig = build_client_config(ca_path, alpn)?;
    let connector: TlsConnector = TlsConnector::from(Arc::new(config));
    let stream: TcpStream = open_plain(address).await?;
    let server_name: ServerName<'static> = ServerName::try_from(VERIFY_NAME)?;
    let session: TlsStream<TcpStream> = connector.connect(server_name, stream).await?;
    Ok(session)
}

/// Opens a TLS session to the server under test.
///
/// # Arguments
///
/// - `&str` - The address of the server.
/// - `&str` - The path of the certificate authority.
/// - `&[u8]` - The ALPN identifier to advertise.
///
/// # Returns
///
/// - `Result<TlsStream<TcpStream>, String>` - The session,
///   or the reason the handshake failed.
pub(crate) async fn open_tls(
    address: &str,
    ca_path: &str,
    alpn: &[u8],
) -> Result<TlsStream<TcpStream>, String> {
    open_tls_inner(address, ca_path, alpn)
        .await
        .map_err(|error: Box<dyn error::Error>| error.to_string())
}

/// Opens the transport one protocol variant writes its bytes over.
///
/// # Arguments
///
/// - `&str` - The address of the server.
/// - `Protocol` - The protocol the transport speaks.
/// - `Option<&str>` - The path of the certificate authority.
///
/// # Returns
///
/// - `Result<Box<dyn Transport>, String>` - The transport, or the reason it could
///   not be opened.
pub(crate) async fn open_transport(
    address: &str,
    protocol: Protocol,
    ca_path: Option<&str>,
) -> Result<Box<dyn Transport>, String> {
    let resolved: String = resolve_address(address).await?.to_string();
    let address: &str = resolved.as_str();
    match protocol {
        Protocol::Http1 => {
            let stream: TcpStream = open_plain(address).await?;
            Ok(Box::new(stream))
        }
        Protocol::Http1Tls => {
            let ca_path: &str = match ca_path {
                Some(ca_path) => ca_path,
                None => return Err(ERROR_TLS_NEEDS_CA.to_owned()),
            };
            let session: TlsStream<TcpStream> = open_tls(address, ca_path, ALPN_HTTP1).await?;
            Ok(Box::new(session))
        }
        Protocol::H2c | Protocol::H2Tls => {
            let transport: Box<dyn Transport> = match protocol {
                Protocol::H2Tls => {
                    let ca_path: &str = match ca_path {
                        Some(ca_path) => ca_path,
                        None => return Err(ERROR_TLS_NEEDS_CA.to_owned()),
                    };
                    let session: TlsStream<TcpStream> =
                        open_tls(address, ca_path, ALPN_HTTP2).await?;
                    Box::new(session)
                }
                _ => {
                    let stream: TcpStream = open_plain(address).await?;
                    Box::new(stream)
                }
            };
            Ok(transport)
        }
        Protocol::Http3 => Err(ERROR_TLS_NEEDS_CA.to_owned()),
    }
}

/// Resolves an address to the socket address the clients connect to.
///
/// The harness names the server by its container name, and the QUIC client
/// takes a numeric address. The name is resolved here, once, so the client
/// does not have to carry a resolver of its own.
///
/// # Arguments
///
/// - `&str` - The address, either numeric or a host name.
///
/// # Returns
///
/// - `Result<SocketAddr, String>` - The socket address, or the reason it could
///   not be resolved.
pub(crate) async fn resolve_address(address: &str) -> Result<SocketAddr, String> {
    if let Ok(parsed) = address.parse::<SocketAddr>() {
        return Ok(parsed);
    }
    let mut first: Option<SocketAddr> = None;
    if let Ok(mut resolved) = lookup_host(address).await {
        first = resolved.next();
    }
    match first {
        Some(resolved) => Ok(resolved),
        None => Err(format!("{ERROR_RESOLVE}: {address}")),
    }
}

/// Opens one HTTP/2 client connection and spawns its background driver.
///
/// # Arguments
///
/// - `&str` - The address of the server under test.
/// - `Protocol` - The protocol the connection speaks.
/// - `Option<&str>` - The path of the certificate authority.
///
/// # Returns
///
/// - `Result<(Http2Sender, JoinHandle<()>), Box<dyn error::Error>>` - The request sender and driver task, or the connection error.
async fn connect_http2(
    address: &str,
    protocol: Protocol,
    ca_path: Option<&str>,
) -> Result<(Http2Sender, JoinHandle<()>), Box<dyn error::Error>> {
    let transport: Box<dyn Transport> = open_transport(address, protocol, ca_path).await?;
    let (sender, connection) = handshake(transport).await?;
    let driver: JoinHandle<()> = spawn(async move {
        let _: bool = connection.await.is_ok();
    });
    Ok((sender, driver))
}

/// Executes one HTTP/2 request/response exchange on an open sender.
///
/// # Arguments
///
/// - `&mut Http2Sender` - The open HTTP/2 request sender.
/// - `&ProtocolCase` - The request case to send.
/// - `&str` - The URI scheme to attach to the request.
///
/// # Returns
///
/// - `Result<usize, Box<dyn error::Error>>` - The response body length, or the exchange error.
async fn exchange_http2(
    sender: &mut Http2Sender,
    case: &ProtocolCase,
    scheme: &str,
) -> Result<usize, Box<dyn error::Error>> {
    let request: Request<()> = build_request(case, scheme, AUTHORITY);
    let (response, mut send_body) = sender.send_request(request, case.body.is_empty())?;
    if !case.body.is_empty() {
        let body: Bytes = Bytes::copy_from_slice(case.body.as_slice());
        send_body.send_data(body, true)?;
    }
    let received: Response<RecvStream> = response.await?;
    let length: usize = read_h2_body(received.into_body()).await?;
    Ok(length)
}

/// Drives one HTTP/2 connection until the deadline.
///
/// # Arguments
///
/// - `Run` - The parameters of the run.
///
/// # Returns
///
/// - `ConnStats` - The counters of the connection.
pub(crate) async fn run_http2(run: Run) -> ConnStats {
    let mut stats: ConnStats = ConnStats::default();
    let (mut sender, driver): (Http2Sender, JoinHandle<()>) =
        match connect_http2(&run.address, run.protocol, run.ca_path.as_deref()).await {
            Ok(pair) => pair,
            Err(_) => return stats,
        };
    let scheme: &str = run.protocol.scheme();
    let _: BarrierWaitResult = run.barrier.wait().await;
    let mut index: usize = 0;
    loop {
        let now: Instant = Instant::now();
        if now >= run.deadline {
            break;
        }
        let Some(case) = index
            .checked_rem(run.cases.len())
            .and_then(|offset: usize| run.cases.get(offset))
        else {
            break;
        };
        index = index.wrapping_add(1);
        let length: usize = match exchange_http2(&mut sender, case, scheme).await {
            Ok(length) => length,
            Err(_) => {
                stats.errors += 1;
                break;
            }
        };
        if length == case.expect_len {
            if now >= run.warmup_until {
                stats.completed += 1;
            }
        } else {
            stats.errors += 1;
        }
        let micros: u128 = now.elapsed().as_micros();
        if now >= run.warmup_until {
            stats
                .latencies_us
                .push(u64::try_from(micros).unwrap_or(u64::MAX));
        }
    }
    driver.abort();
    stats
}

/// Sends one HTTP/2 request on a connection that is opened for it alone.
///
/// # Arguments
///
/// - `&str` - The address of the server under test.
/// - `&ProtocolCase` - The request to send.
/// - `Protocol` - The protocol the connection speaks.
/// - `Option<&str>` - The path of the certificate authority.
///
/// # Returns
///
/// - `Result<usize, String>` - The body length of the answer, or the reason the
///   exchange failed.
pub(crate) async fn send_one_http2(
    address: &str,
    case: &ProtocolCase,
    protocol: Protocol,
    ca_path: Option<&str>,
) -> Result<usize, String> {
    let (mut sender, driver): (Http2Sender, JoinHandle<()>) =
        connect_http2(address, protocol, ca_path)
            .await
            .map_err(|error: Box<dyn error::Error>| error.to_string())?;
    let scheme: &str = protocol.scheme();
    let result: Result<usize, String> = exchange_http2(&mut sender, case, scheme)
        .await
        .map_err(|error: Box<dyn error::Error>| error.to_string());
    driver.abort();
    result
}

/// Drives one short HTTP/2 connection: one connection, one request, torn down.
///
/// # Arguments
///
/// - `Run` - The parameters of the run.
///
/// # Returns
///
/// - `ConnStats` - The counters of the connection.
pub(crate) async fn run_http2_short(run: Run) -> ConnStats {
    let mut stats: ConnStats = ConnStats::default();
    let _: BarrierWaitResult = run.barrier.wait().await;
    let interval: Duration = Duration::from_nanos(
        1_000_000_000 * u64::try_from(run.connections).unwrap_or(1) / run.rate_per_sec.max(1),
    );
    let mut next_open: Instant = Instant::now();
    let mut index: usize = 0;
    loop {
        let now: Instant = Instant::now();
        if now >= run.deadline {
            break;
        }
        let Some(case) = index
            .checked_rem(run.cases.len())
            .and_then(|offset: usize| run.cases.get(offset))
        else {
            break;
        };
        index = index.wrapping_add(1);
        if now < next_open {
            sleep(next_open - now).await;
        }
        next_open += interval;
        let now: Instant = Instant::now();
        if now >= run.deadline {
            break;
        }
        match send_one_http2(&run.address, case, run.protocol, run.ca_path.as_deref()).await {
            Ok(length) => {
                if length == case.expect_len {
                    if now >= run.warmup_until {
                        stats.completed += 1;
                    }
                } else {
                    stats.errors += 1;
                }
            }
            Err(_) => {
                stats.errors += 1;
            }
        }
        let micros: u128 = now.elapsed().as_micros();
        if now >= run.warmup_until {
            stats
                .latencies_us
                .push(u64::try_from(micros).unwrap_or(u64::MAX));
        }
    }
    stats
}

/// Executes one HTTP/3 request/response exchange on an open sender.
///
/// # Arguments
///
/// - `&mut Http3Sender` - The open HTTP/3 request sender.
/// - `&ProtocolCase` - The request case to send.
///
/// # Returns
///
/// - `Result<usize, Box<dyn error::Error>>` - The response body length, or the exchange error.
async fn exchange_http3(
    sender: &mut Http3Sender,
    case: &ProtocolCase,
) -> Result<usize, Box<dyn error::Error>> {
    let request: Request<()> = build_request(case, SCHEME_SECURE, AUTHORITY);
    let mut stream: RequestStream<BidiStream<Bytes>, Bytes> = sender.send_request(request).await?;
    if !case.body.is_empty() {
        let body: Bytes = Bytes::copy_from_slice(case.body.as_slice());
        stream.send_data(body).await?;
    }
    stream.finish().await?;
    let _: Response<()> = stream.recv_response().await?;
    let mut length: usize = 0;
    while let Some(chunk) = stream.recv_data().await? {
        length += chunk.chunk().len();
    }
    Ok(length)
}

/// Drives one HTTP/3 connection until the deadline.
///
/// # Arguments
///
/// - `Run` - The parameters of the run.
///
/// # Returns
///
/// - `ConnStats` - The counters of the connection.
pub(crate) async fn run_http3(run: Run) -> ConnStats {
    let mut stats: ConnStats = ConnStats::default();
    let Some(ca_path) = run.ca_path.clone() else {
        return stats;
    };
    let server: SocketAddr = match resolve_address(&run.address).await {
        Ok(server) => server,
        Err(_) => return stats,
    };
    let (endpoint, connecting): (Endpoint, Connecting) =
        match open_quic_connecting(&ca_path, server) {
            Ok(pair) => pair,
            Err(_) => return stats,
        };
    let (client, mut sender) = match connecting.await {
        Ok(connection) => match builder().build(h3_quinn::Connection::new(connection)).await {
            Ok(pair) => pair,
            Err(_) => return stats,
        },
        Err(_) => return stats,
    };
    let driver: JoinHandle<()> = spawn(async move {
        let mut client: Http3Connection = client;
        drop(poll_fn(|context: &mut Context<'_>| client.poll_close(context)).await);
    });
    let _: BarrierWaitResult = run.barrier.wait().await;
    let mut index: usize = 0;
    loop {
        let now: Instant = Instant::now();
        if now >= run.deadline {
            break;
        }
        let Some(case) = index
            .checked_rem(run.cases.len())
            .and_then(|offset: usize| run.cases.get(offset))
        else {
            break;
        };
        index = index.wrapping_add(1);
        let length: usize = match exchange_http3(&mut sender, case).await {
            Ok(length) => length,
            Err(_) => {
                stats.errors += 1;
                break;
            }
        };
        if length == case.expect_len {
            if now >= run.warmup_until {
                stats.completed += 1;
            }
        } else {
            stats.errors += 1;
        }
        let micros: u128 = now.elapsed().as_micros();
        if now >= run.warmup_until {
            stats
                .latencies_us
                .push(u64::try_from(micros).unwrap_or(u64::MAX));
        }
    }
    driver.abort();
    endpoint.close(0u8.into(), QUIC_CLOSE_REASON);
    stats
}

/// Sends one HTTP/3 request on a connection that is opened for it alone.
///
/// # Arguments
///
/// - `&str` - The address of the server under test.
/// - `&ProtocolCase` - The request to send.
/// - `Option<String>` - The path of the certificate authority.
///
/// # Returns
///
/// - `Result<usize, String>` - The body length of the answer, or the reason the
///   exchange failed.
pub(crate) async fn send_one_http3(
    address: &str,
    case: &ProtocolCase,
    ca_path: Option<String>,
) -> Result<usize, String> {
    let ca_path: String = match ca_path {
        Some(ca_path) => ca_path,
        None => return Err(ERROR_TLS_NEEDS_CA.to_owned()),
    };
    let server: SocketAddr = resolve_address(address).await?;
    let (endpoint, connecting): (Endpoint, Connecting) = open_quic_connecting(&ca_path, server)?;
    let (client, mut sender) = match connecting
        .await
        .map_err(|error: ConnectionError| error.to_string())
    {
        Ok(connection) => match builder().build(h3_quinn::Connection::new(connection)).await {
            Ok(pair) => pair,
            Err(error) => return Err(error.to_string()),
        },
        Err(error) => return Err(error),
    };
    let driver: JoinHandle<()> = spawn(async move {
        let mut client: Http3Connection = client;
        drop(poll_fn(|context: &mut Context<'_>| client.poll_close(context)).await);
    });
    let result: Result<usize, String> = exchange_http3(&mut sender, case)
        .await
        .map_err(|error: Box<dyn error::Error>| error.to_string());
    driver.abort();
    endpoint.close(0u8.into(), QUIC_CLOSE_REASON);
    result
}

/// Drives one short HTTP/3 connection: one connection, one request, torn down.
///
/// # Arguments
///
/// - `Run` - The parameters of the run.
///
/// # Returns
///
/// - `ConnStats` - The counters of the connection.
pub(crate) async fn run_http3_short(run: Run) -> ConnStats {
    let mut stats: ConnStats = ConnStats::default();
    let _: BarrierWaitResult = run.barrier.wait().await;
    let interval: Duration = Duration::from_nanos(
        1_000_000_000 * u64::try_from(run.connections).unwrap_or(1) / run.rate_per_sec.max(1),
    );
    let mut next_open: Instant = Instant::now();
    let mut index: usize = 0;
    loop {
        let now: Instant = Instant::now();
        if now >= run.deadline {
            break;
        }
        let Some(case) = index
            .checked_rem(run.cases.len())
            .and_then(|offset: usize| run.cases.get(offset))
        else {
            break;
        };
        index = index.wrapping_add(1);
        if now < next_open {
            sleep(next_open - now).await;
        }
        next_open += interval;
        let now: Instant = Instant::now();
        if now >= run.deadline {
            break;
        }
        match send_one_http3(&run.address, case, run.ca_path.clone()).await {
            Ok(length) => {
                if length == case.expect_len {
                    if now >= run.warmup_until {
                        stats.completed += 1;
                    }
                } else {
                    stats.errors += 1;
                }
            }
            Err(_) => {
                stats.errors += 1;
            }
        }
        let micros: u128 = now.elapsed().as_micros();
        if now >= run.warmup_until {
            stats
                .latencies_us
                .push(u64::try_from(micros).unwrap_or(u64::MAX));
        }
    }
    stats
}

/// Builds the request one case of the mix carries.
///
/// # Arguments
///
/// - `&ProtocolCase` - The case.
/// - `&str` - The scheme the request carries.
/// - `&str` - The authority the request addresses.
///
/// # Returns
///
/// - `Request<()>` - The request.
pub(crate) fn build_request(case: &ProtocolCase, scheme: &str, authority: &str) -> Request<()> {
    let text: String = String::from_utf8_lossy(&case.bytes).to_string();
    let mut lines: Vec<&str> = text.split("\r\n").collect();
    let target: &str = lines.first().copied().unwrap_or_default();
    let mut fields: Vec<&str> = target.split(' ').collect();
    let method: &str = fields.first().copied().unwrap_or(METHOD_GET);
    let path: &str = fields.get(1).copied().unwrap_or(PATH_ROOT);
    fields.clear();
    let mut request: Request<()> = Request::new(());
    *request.method_mut() = match Method::from_bytes(method.as_bytes()) {
        Ok(method) => method,
        Err(_) => Method::GET,
    };
    let uri: String = format!("{scheme}://{authority}{path}");
    match uri.parse::<Uri>() {
        Ok(parsed) => *request.uri_mut() = parsed,
        Err(_) => *request.uri_mut() = Uri::from_static("/"),
    }
    let mut headers: HeaderMap = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(authority) {
        headers.insert(HOST, value);
    }
    headers.insert(ACCEPT, HeaderValue::from_static(HEADER_ACCEPT));
    headers.insert(USER_AGENT, HeaderValue::from_static(HEADER_USER_AGENT));
    headers.insert(
        HeaderName::from_static(HEADER_TAG),
        HeaderValue::from_static(HEADER_TAG_VALUE),
    );
    *request.headers_mut() = headers;
    lines.clear();
    request
}

/// Reads the body of one HTTP/2 response.
///
/// # Arguments
///
/// - `RecvStream` - The receive half of the response stream.
///
/// # Returns
///
/// - `Result<usize, String>` - The body length, or the reason the body could
///   not be read.
pub(crate) async fn read_h2_body(mut body: RecvStream) -> Result<usize, String> {
    let mut length: usize = 0;
    while let Some(chunk) = body.data().await {
        let chunk: Bytes = match chunk {
            Ok(chunk) => chunk,
            Err(error) => return Err(error.to_string()),
        };
        length += chunk.len();
    }
    Ok(length)
}
