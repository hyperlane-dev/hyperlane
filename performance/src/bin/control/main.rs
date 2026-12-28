//! hyperlane-performance-control
//!
//! The machine-ceiling reference of the hyperlane benchmark harness.
//!
//! It answers the same request shapes as the server under test, with one read
//! and one write per request and no framework in the way. The number it
//! reaches is the ceiling the machine allows, so a drop in it means the
//! machine moved rather than the framework.
mod config;
mod r#protocol;

#[cfg(test)]
#[path = "../../../tests/control/mod.rs"]
mod tests;

pub(crate) use config::*;
pub(crate) use r#protocol::*;

use std::{env::var, error, io, net::SocketAddr, process::exit, sync::Arc};

use bytes::{Buf, Bytes};
use futures::future::{Either, select};
use h2::{self, RecvStream, SendStream, server::handshake};
use h3::{
    self,
    error::StreamError,
    server::{RequestStream, builder},
};
use h3_quinn::{self, BidiStream};
use http::{HeaderValue, Response, header::CONTENT_LENGTH};
use quinn::{self, Connection, Endpoint, crypto::rustls::QuicServerConfig};
use ring::{
    error::Unspecified,
    rand::{self, SystemRandom},
};
use rustls::{
    self, Error, ServerConfig, SignatureScheme, SupportedProtocolVersion,
    crypto::{
        self, CryptoProvider, GetRandomFailed, KeyProvider, WebPkiSupportedAlgorithms,
        ring::{DEFAULT_CIPHER_SUITES, DEFAULT_KX_GROUPS, sign::any_supported_type},
    },
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::SigningKey,
    version::{TLS12, TLS13},
};
use rustls_pki_types::pem;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    signal::ctrl_c,
    spawn,
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use webpki::ring::{
    ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P384_SHA256, ECDSA_P384_SHA384, ED25519,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY, RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
};

#[cfg(test)]
use std::{
    collections::VecDeque,
    env::temp_dir,
    fs,
    path::PathBuf,
    pin::Pin,
    process::id,
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use {
    futures::future::poll_fn,
    h2::Reason,
    h3::client,
    http::{Method, Request},
    hyperlane_performance::CertificateGenerator,
    quinn::crypto::rustls::QuicClientConfig,
    rustls::{ClientConfig, RootCertStore},
    tokio::{
        io::{DuplexStream, ReadBuf, duplex},
        time::sleep,
    },
};

/// The HTTP/2 server connection, distinct from the QUIC connection.
pub(crate) type Http2Connection = h2::server::Connection<Box<dyn Transport>, Bytes>;
/// The HTTP/3 server connection, distinct from the QUIC connection.
pub(crate) type Http3Connection = h3::server::Connection<h3_quinn::Connection, Bytes>;

/// Starts the control server and serves until it is shut down.
///
/// The address comes from the environment, so the entry point does not have to
/// know it. The protocol comes from the environment too, so one image serves
/// every row of the measurement matrix.
///
/// # Returns
///
/// - `Result<(), String>` - Nothing, or the reason the server could not start.
async fn serve() -> Result<(), String> {
    let address: String = match var(ENV_ADDRESS) {
        Ok(address) => address,
        Err(_) => DEFAULT_ADDRESS.to_owned(),
    };
    let protocol: Protocol = match var(ENV_PROTOCOL) {
        Ok(name) => match Protocol::from_name(&name) {
            Some(protocol) => protocol,
            None => return Err(format!("unknown protocol {name}")),
        },
        Err(_) => Protocol::Http1,
    };
    let certificate: Option<String> = var(ENV_TLS_CERTIFICATE).ok();
    let key: Option<String> = var(ENV_TLS_KEY).ok();
    match protocol {
        Protocol::Http3 => serve_http3(&address, certificate, key).await,
        _ => serve_stream(&address, protocol, certificate, key).await,
    }
}

/// Serves the socket-based protocols.
///
/// # Arguments
///
/// - `&str` - The address to bind.
/// - `Protocol` - The protocol to speak.
/// - `Option<String>` - The path of the certificate chain.
/// - `Option<String>` - The path of the private key.
///
/// # Returns
///
/// - `Result<(), String>` - Nothing, or the reason the server could not start.
async fn serve_stream(
    address: &str,
    protocol: Protocol,
    certificate: Option<String>,
    key: Option<String>,
) -> Result<(), String> {
    let listener: TcpListener = match TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => return Err(error.to_string()),
    };
    let acceptor: Option<TlsAcceptor> = match (protocol.uses_tls(), certificate, key) {
        (true, Some(certificate), Some(key)) => {
            let config: ServerConfig = build_server_config(&certificate, &key, protocol.alpn())?;
            Some(TlsAcceptor::from(Arc::new(config)))
        }
        (true, _, _) => return Err("the TLS protocol needs a certificate and a key".to_owned()),
        _ => None,
    };
    println!("hyperlane-performance-control ready on {address} speaking {protocol:?}");
    let mut accept_task: JoinHandle<Result<(), String>> = spawn(async move {
        loop {
            let (stream, _): (TcpStream, SocketAddr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => return Err(error.to_string()),
            };
            let _: Result<(), io::Error> = stream.set_nodelay(true);
            let acceptor: Option<TlsAcceptor> = acceptor.clone();
            spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        let session: TlsStream<TcpStream> = match acceptor.accept(stream).await {
                            Ok(session) => session,
                            Err(_) => return,
                        };
                        let transport: Box<dyn Transport> = Box::new(session);
                        let _: Result<(), String> = match protocol {
                            Protocol::H2c | Protocol::H2Tls => serve_http2(transport).await,
                            _ => serve_http1(transport).await,
                        };
                    }
                    None => {
                        let transport: Box<dyn Transport> = Box::new(stream);
                        let _: Result<(), String> = match protocol {
                            Protocol::H2c | Protocol::H2Tls => serve_http2(transport).await,
                            _ => serve_http1(transport).await,
                        };
                    }
                }
            });
        }
    });
    let mut stop_task: JoinHandle<()> = spawn(async move {
        let _: Result<(), io::Error> = ctrl_c().await;
    });
    match select(&mut accept_task, &mut stop_task).await {
        Either::Left((result, _)) => {
            stop_task.abort();
            result.unwrap_or(Ok(()))
        }
        Either::Right(_) => {
            accept_task.abort();
            Ok(())
        }
    }
}

/// Builds the bound QUIC endpoint for HTTP/3 traffic.
///
/// # Arguments
///
/// - `&str` - The address to bind.
/// - `&str` - The path of the certificate chain.
/// - `&str` - The path of the private key.
///
/// # Returns
///
/// - `Result<Endpoint, Box<dyn error::Error>>` - The bound QUIC endpoint, or the setup error.
fn build_quic_endpoint(
    address: &str,
    certificate: &str,
    key: &str,
) -> Result<Endpoint, Box<dyn error::Error>> {
    let config: ServerConfig = build_server_config(certificate, key, ALPN_HTTP3)?;
    let quic: QuicServerConfig = QuicServerConfig::try_from(config)?;
    let bind: SocketAddr = address.parse()?;
    let endpoint: Endpoint =
        Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(quic)), bind)?;
    Ok(endpoint)
}

/// Serves the HTTP/3 protocol over QUIC.
///
/// # Arguments
///
/// - `&str` - The address to bind.
/// - `Option<String>` - The path of the certificate chain.
/// - `Option<String>` - The path of the private key.
///
/// # Returns
///
/// - `Result<(), String>` - Nothing, or the reason the server could not start.
async fn serve_http3(
    address: &str,
    certificate: Option<String>,
    key: Option<String>,
) -> Result<(), String> {
    let (Some(certificate), Some(key)) = (certificate, key) else {
        return Err(ERROR_HTTP3_NEEDS_TLS.to_owned());
    };
    let endpoint: Endpoint = build_quic_endpoint(address, &certificate, &key)
        .map_err(|error: Box<dyn error::Error>| error.to_string())?;
    let shutdown_endpoint: Endpoint = endpoint.clone();
    let shutdown_task: JoinHandle<()> = spawn(async move {
        let _: Result<(), io::Error> = ctrl_c().await;
        shutdown_endpoint.close(0u8.into(), QUIC_CLOSE_REASON);
    });
    println!("hyperlane-performance-control ready on {address} speaking Http3");
    while let Some(incoming) = endpoint.accept().await {
        let connection: Connection = match incoming.await {
            Ok(connection) => connection,
            Err(_) => continue,
        };
        spawn(async move {
            let _: Result<(), String> = serve_http3_connection(connection).await;
        });
    }
    shutdown_task.abort();
    Ok(())
}

/// Serves until the process stops.
#[tokio::main]
async fn main() {
    if let Err(error) = serve().await {
        eprintln!("{error}");
        exit(1);
    }
}
