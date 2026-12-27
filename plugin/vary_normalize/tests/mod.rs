mod vary_normalize;

pub(super) use super::*;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{self, Poll},
    time::Instant,
};

use hyperlane::{RequestConfig, Transport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
