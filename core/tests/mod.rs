mod config;
mod context;
mod error;
mod fmt_helper;
mod framing;
mod hook;
mod openapi;
mod protocol;
mod route;
mod security;
mod server;
#[cfg(target_os = "linux")]
mod uring;

use {super::*, fmt_helper::r#fn::*};

use std::{
    any::Any,
    collections::VecDeque,
    future::ready,
    hash::DefaultHasher,
    io, iter,
    net::{AddrParseError, SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use std::{
    future::pending,
    os::fd::IntoRawFd,
    panic::{catch_unwind, resume_unwind},
};

use bytes::{Buf, Bytes};
use h2::{
    self, Error, RecvStream, SendStream,
    client::{ResponseFuture, SendRequest, handshake},
};
use h3::{
    client::{self, RequestStream, new},
    error::{Code, StreamError},
};
use h3_quinn::{BidiStream, OpenStreams};
use http::{self, HeaderMap, HeaderValue, Uri, Version, request::Builder};
use quinn::{
    self, ConnectError, Connecting, Endpoint, crypto::rustls::HandshakeData,
    crypto::rustls::QuicClientConfig,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, InvalidDnsNameError, ServerName, pem::PemObject},
};
use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    spawn,
    sync::MutexGuard,
    sync::Notify,
    sync::oneshot::Receiver,
    sync::oneshot::Sender,
    task::JoinHandle,
    time::error::Elapsed,
    time::{sleep, timeout},
};
use tokio_rustls::{Connect, TlsConnector, client::TlsStream};
