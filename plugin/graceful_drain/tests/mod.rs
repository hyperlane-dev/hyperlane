mod graceful_drain;

pub(super) use super::*;

use std::{net::SocketAddr, time::Duration};

use hyperlane::{HttpVersion, Request, RequestConfig};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
