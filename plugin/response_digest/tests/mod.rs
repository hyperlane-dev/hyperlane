mod response_digest;

pub(super) use super::*;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{self, Poll},
};

use hyperlane::{RequestConfig, Transport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
