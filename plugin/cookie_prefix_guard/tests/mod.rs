mod cookie_prefix_guard;

pub(super) use super::*;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    str::from_utf8,
    sync::Mutex,
    task::{self, Poll},
    time::Instant,
};

use hyperlane::{Method, RequestConfig, Transport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
