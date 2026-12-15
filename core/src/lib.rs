//! hyperlane-core
//!
//! A lightweight, high-performance, and cross-platform Rust
//! HTTP server library built on Tokio. It simplifies modern
//! web service development by providing built-in support
//! for middleware, WebSocket, Server-Sent Events (SSE),
//! and raw TCP communication. With a unified and ergonomic
//! API across Windows, Linux, and MacOS, it enables developers
//! to build robust, scalable, and event-driven network
//! applications with minimal overhead and maximum flexibility.

mod config;
mod context;
mod error;
mod hook;
mod listener;
mod openapi;
mod protocol;
mod route;
mod server;
mod tls;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {
    config::{ServerConfig, *},
    context::*,
    error::*,
    hook::*,
    openapi::*,
    route::*,
    server::*,
};

pub use {
    http_type::{Method, Request, Response, *},
    inventory,
};

pub(crate) use {listener::*, protocol::*, route::FastAsciiClass, tls::*};

use std::{
    any::Any,
    cell::{RefCell, RefMut},
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    error::Error,
    fmt, fs,
    future::{Future, poll_fn},
    hash::{Hash, Hasher},
    io::{self, ErrorKind, IoSlice, IoSliceMut, Write, stderr, stdout},
    marker::{PhantomData, PhantomPinned},
    mem::{self, ManuallyDrop, MaybeUninit},
    net::{self, SocketAddr},
    num::ParseIntError,
    panic::AssertUnwindSafe,
    pin::{Pin, pin},
    process::abort,
    ptr,
    str::{Split, SplitWhitespace, Utf8Error, from_utf8, from_utf8_unchecked},
    sync::{
        self, Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicUsize},
    },
    task::{self, Poll, Waker},
    thread,
    time::Duration,
};

use {
    bytes::{Buf, Bytes},
    futures::{FutureExt, StreamExt, stream::FuturesUnordered},
    h2::{
        self, Reason,
        server::{Builder, SendResponse},
    },
    http::{
        self, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri,
        request::Parts,
        uri::{Authority, Scheme},
    },
    inventory::collect,
    lombok_macros::*,
    quinn::{
        self, AsyncUdpSocket, Chunk, Connection, ConnectionId, ConnectionIdGenerator, Endpoint,
        EndpointConfig, Incoming, ReadError, RecvStream, Runtime, SendStream, TokioRuntime,
        TransportConfig, UdpPoller, VarInt, WriteError,
        crypto::rustls::{HandshakeData, NoInitialCipherSuite, QuicServerConfig},
        udp::{BATCH_SIZE, RecvMeta, Transmit},
    },
    raw_ptr_cast::{
        InlineDropGuard, InlineStorage, RawPtr, StackBuf, addr_from_arc, addr_from_mut,
        addr_from_ref, clone_from_addr, extend_lifetime, extend_lifetime_mut_from_ref,
        mut_from_addr, ref_from_addr, uninit_slice_assume_init, uninit_slice_assume_init_mut,
    },
    regex::Regex,
    rustls::{
        self, SupportedCipherSuite, SupportedProtocolVersion,
        crypto::{
            CryptoProvider, SecureRandom,
            ring::{
                Ticketer,
                cipher_suite::{
                    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256,
                    TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
                },
            },
        },
        pki_types::{
            CertificateDer, PrivateKeyDer,
            pem::{self, PemObject},
        },
        server::{ServerConnectionData, ServerSessionMemoryCache, UnbufferedServerConnection},
        unbuffered::{
            AppDataRecord, ConnectionState, EncodeError, EncodeTlsData, EncryptError, ReadTraffic,
            UnbufferedStatus, WriteTraffic,
        },
        version::{TLS12, TLS13},
    },
    serde::{Deserialize, Serialize},
    socket2::{Domain, SockRef, Socket, Type},
    tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
        net::{TcpListener, TcpStream, lookup_host},
        runtime, spawn,
        sync::watch::{
            self, Receiver, Sender, channel,
            error::{RecvError, SendError},
        },
        task::{JoinError, JoinHandle, spawn_blocking},
        time::{Instant, Sleep, error::Elapsed, sleep, sleep_until, timeout},
    },
};

#[cfg(not(target_os = "linux"))]
use tokio::runtime::Handle;

#[cfg(all(test, not(target_os = "linux")))]
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    task::Wake,
};

#[cfg(test)]
use {
    h2::client::{self, ResponseFuture, SendRequest},
    quinn::{ConnectionError, crypto::rustls::QuicClientConfig},
    rustls::{
        ClientConfig, RootCertStore, client::UnbufferedClientConnection, crypto::GetRandomFailed,
        pki_types::ServerName,
    },
    std::{
        env::temp_dir,
        net::{IpAddr, UdpSocket},
        panic::catch_unwind,
        path::PathBuf,
        process,
    },
    tokio::{
        io::{DuplexStream, duplex},
        sync::Notify,
    },
    tokio_rustls::{TlsConnector, client::TlsStream},
};

#[cfg(target_os = "linux")]
use {
    io_uring::{IoUring, opcode, squeue, types},
    libc::{
        AF_INET, AF_INET6, EAGAIN, EBUSY, ECANCELED, EFD_CLOEXEC, EFD_NONBLOCK, EINTR, EPIPE,
        IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_HOPS, MSG_MORE, MSG_WAITALL, POLLIN,
        SHUT_WR, SOCK_CLOEXEC, SOCK_NONBLOCK, c_int, close, eventfd, read, setsockopt, shutdown,
        sockaddr, sockaddr_in, sockaddr_in6, sockaddr_storage, socklen_t, write,
    },
    raw_ptr_cast::{as_c_void_mut_ptr, as_c_void_ptr, cast_mut_ptr, read_cast},
    std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
        os::fd::{AsRawFd, RawFd},
        slice,
        sync::mpsc::{SyncSender, sync_channel},
        task::Wake,
    },
    tokio::runtime::{EnterGuard, Handle},
};
