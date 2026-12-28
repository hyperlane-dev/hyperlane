//! http-request
//!
//! An HTTP request library providing client-side HTTP request construction and response parsing.

mod client;
mod common;
mod pool;
mod protocol;
mod request;
mod response;
mod tls;
mod utils;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {client::*, request::*, response::*};

pub use http_type::{
    ACCEPT, ACCEPT_ANY, BR_BYTES, COLON_U8, CONTENT_LENGTH, CONTENT_TYPE, Compress, ContentType,
    HOST, HTTP_BR_BYTES, HTTPS_LOWERCASE, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus,
    HttpUrlComponents, HttpVersion, LOCATION, Method, Protocol, QUERY, RequestError, SPACE_U8,
    TAB_U8, USER_AGENT,
};

pub use std::{
    cmp,
    collections::{HashMap, HashSet, VecDeque},
    fmt::{self, Debug, Display, Formatter},
    io::{self, ErrorKind, Read, Write},
    mem,
    net::{Ipv4Addr, Ipv6Addr, TcpStream},
    pin::Pin,
    str::{Utf8Error, from_utf8},
    string::FromUtf8Error,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
    vec::IntoIter,
};

pub use {
    http_type::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    rustls::{
        ClientConfig, ClientConnection, Error, RootCertStore, StreamOwned,
        pki_types::{InvalidDnsNameError, ServerName},
    },
    serde::Serialize,
    serde_json::to_vec,
    tokio_rustls::{TlsConnector, client::TlsStream},
    webpki_roots::TLS_SERVER_ROOTS,
};

pub use common::*;
pub use lombok_macros::*;

pub(crate) use {pool::*, protocol::*, tls::*};

use std::{
    array,
    borrow::Cow,
    cell::{RefCell, RefMut},
    future::poll_fn,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    ptr, slice,
    str::from_utf8_unchecked,
    sync::{
        Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

use {
    bytes::Bytes,
    core::hash::BuildHasherDefault,
    h2::{
        RecvStream, SendStream,
        client::{Builder, SendRequest},
    },
    http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri},
    http_type::{
        BodyPart, CLOSE, COMMA_U8, CONNECT, CONNECTION, COOKIE, CookieBuilder, DEFAULT_HTTP_PATH,
        DELETE, GET, HEAD, HTTP_VERSION_1_0, HTTP_VERSION_1_1, HTTP_VERSION_2, KEEP_ALIVE, OPTIONS,
        PATCH, POINT_U8, POST, PUT, QUERY_U8, ROOT_PATH_U8, SET_COOKIE, TRACE, ZERO_STR_U8,
        tokio::{self, time::error::Elapsed},
    },
    ring::{
        error::Unspecified,
        rand::{self, SystemRandom},
    },
    rustls::{
        DEFAULT_VERSIONS, SignatureScheme, SupportedProtocolVersion,
        client::Resumption,
        crypto::{
            self, CryptoProvider, GetRandomFailed, KeyProvider, WebPkiSupportedAlgorithms,
            ring::{DEFAULT_CIPHER_SUITES, DEFAULT_KX_GROUPS, sign::any_supported_type},
        },
        sign::SigningKey,
    },
    rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    serde::de::DeserializeOwned,
    serde_json::from_slice,
    webpki::ring::{
        ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P384_SHA256, ECDSA_P384_SHA384, ED25519,
        RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        RSA_PSS_2048_8192_SHA256_LEGACY_KEY, RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    },
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, uint8x16x4_t, uint32x4_t, vandq_u8, vandq_u32, vceqq_u8, vcgeq_u8, vcleq_u8,
    vcltq_u8, vdupq_n_u8, vdupq_n_u32, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8, vmvnq_u8,
    vorrq_u8, vorrq_u32, vqtbl1q_u8, vqtbl4q_u8, vreinterpret_u64_u8, vreinterpretq_u8_u32,
    vreinterpretq_u16_u8, vreinterpretq_u32_u8, vshlq_n_u32, vshrn_n_u16, vshrq_n_u8, vshrq_n_u32,
    vst1q_u8, vtstq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set_epi32, _mm_set1_epi8,
    _mm_set1_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128,
};
