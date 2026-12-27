mod slowloris_guard;

pub(super) use super::*;

use std::{
    io,
    net::{Ipv6Addr, SocketAddr},
    thread::sleep,
    time::Duration,
};

use hyperlane::{HttpVersion, Method, Request, RequestConfig};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
