//! http-request
//!
//! An HTTP request library providing client-side HTTP request construction and response parsing.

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

pub use {request::*, response::*};

pub use http_type::{
    ACCEPT, ACCEPT_ANY, BR_BYTES, COLON_U8, CONTENT_LENGTH, CONTENT_TYPE, Compress, ContentType,
    HOST, HTTP_BR_BYTES, HTTPS_LOWERCASE, HashMapXxHash3_64, HttpStatus, HttpUrlComponents,
    HttpVersion, LOCATION, Method, Protocol, QUERY, RequestError, RequestHeadersKey,
    RequestHeadersValue, ResponseStatusCode, SPACE_U8, TAB_U8, USER_AGENT, hash_map_xx_hash3_64,
};

pub use std::{
    cmp,
    collections::{HashMap, HashSet, VecDeque},
    fmt::{self, Debug, Display, Formatter},
    io::{self, Read, Write},
    mem,
    net::{Ipv4Addr, Ipv6Addr, TcpStream},
    pin::Pin,
    str::from_utf8,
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
    borrow::Cow,
    cell::{RefCell, RefMut},
    mem::MaybeUninit,
    net::{SocketAddr, ToSocketAddrs},
    slice,
    str::from_utf8_unchecked,
    sync::{Mutex, OnceLock},
    thread,
    time::Instant,
};

use {
    bytes::Bytes,
    core::hash::BuildHasherDefault,
    h2::{RecvStream, client::SendRequest},
    http::{HeaderName, HeaderValue, Request, Response, StatusCode, Uri, request::Builder},
    http_type::{
        BodyPart, CLOSE, COMMA_U8, CONNECT, CONNECTION, COOKIE, CookieBuilder, Cookies,
        DEFAULT_HTTP_PATH, DELETE, GET, HEAD, HTTP_VERSION_1_0, HTTP_VERSION_1_1, HTTP_VERSION_2,
        KEEP_ALIVE, OPTIONS, PATCH, POINT_U8, POST, PUT, QUERY_U8, ROOT_PATH_U8, SET_COOKIE, TRACE,
        ZERO_STR_U8, tokio,
    },
    rustls::client::Resumption,
    rustls_pki_types::{CertificateDer, pem::PemObject},
    serde::de::DeserializeOwned,
    serde_json::from_slice,
};
