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
    cell::{RefCell, RefMut, UnsafeCell},
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    error::Error,
    fmt,
    future::{Future, poll_fn},
    hash::{Hash, Hasher},
    io::{self, ErrorKind, IoSlice, Write, stderr, stdout},
    marker::{PhantomData, PhantomPinned},
    mem::{self, ManuallyDrop, MaybeUninit},
    net::{self, SocketAddr},
    num::ParseIntError,
    ops::{Deref, DerefMut},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    ptr, slice,
    str::{Split, SplitWhitespace, Utf8Error, from_utf8, from_utf8_unchecked},
    sync::{
        self, Arc, OnceLock, PoisonError, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicUsize},
    },
    task::{self, Poll, Waker},
    thread,
    time::Duration,
};

use {
    bytes::{Bytes, BytesMut},
    futures::{FutureExt, StreamExt, stream::FuturesUnordered},
    http::uri::Scheme,
    inventory::collect,
    lombok_macros::*,
    quinn::{
        self, AckFrequencyConfig, Chunk, Connection, Endpoint, EndpointConfig, Incoming, ReadError,
        RecvStream, SendStream, TokioRuntime, TransportConfig, VarInt, WriteError,
        crypto::rustls::{HandshakeData, NoInitialCipherSuite, QuicServerConfig},
    },
    raw_ptr_cast::{
        InlineDropGuard, InlineStorage, RawAddr, RawCast, RawPtr, StackBuf, VecSpareWriter,
    },
    regex::Regex,
    ring::{
        aead::{
            AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, Tag,
            UnboundKey,
        },
        error::Unspecified,
    },
    rustls::{
        self, CipherSuite, ConnectionTrafficSecrets, ExtractedSecrets, SupportedCipherSuite,
        SupportedProtocolVersion,
        crypto::{
            CryptoProvider,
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
        kernel::KernelConnection,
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
        spawn,
        sync::watch::{
            self, Receiver, Sender, channel,
            error::{RecvError, SendError},
        },
        task::{JoinError, JoinHandle, spawn_blocking},
        time::{Instant, Sleep, error::Elapsed, sleep, sleep_until, timeout},
    },
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

#[cfg(all(test, not(target_os = "linux")))]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(any(target_os = "linux", test))]
use std::{fs, sync::Mutex};

#[cfg(test)]
use {
    h2::{
        self,
        client::{self, ResponseFuture, SendRequest},
    },
    http::{self, HeaderMap, HeaderName, HeaderValue, Uri, request::Parts, uri::Authority},
    quinn::{ConnectionError, crypto::rustls::QuicClientConfig},
    rustls::{
        ClientConfig, RootCertStore, client::UnbufferedClientConnection, pki_types::ServerName,
    },
    std::{
        env::temp_dir,
        net::{IpAddr, UdpSocket},
        path::PathBuf,
        process,
        sync::MutexGuard,
    },
    tokio::{
        io::{DuplexStream, duplex},
        runtime,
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
    std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
        os::fd::{AsRawFd, RawFd},
        sync::mpsc::{SyncSender, sync_channel},
        task::Wake,
    },
    tokio::runtime::{EnterGuard, Handle},
};
