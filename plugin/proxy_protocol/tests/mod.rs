mod proxy_protocol;

use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    str::from_utf8,
    sync::{Arc, OnceLock},
    task,
};

use hyperlane::{
    ArcAnySendSync, Context, FORWARDED, HttpVersion, Method, Request, RequestConfig, ServerHook,
    Status, Stream, Transport, X_FORWARDED_FOR, X_REAL_IP,
    tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
        net::{TcpListener, TcpStream},
    },
};

use crate::*;
