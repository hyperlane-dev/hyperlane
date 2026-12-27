mod canary_header;

pub(super) use super::*;

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use hyperlane::{Method, RequestConfig};
use tokio::{
    net::{TcpListener, TcpStream},
    spawn,
    task::JoinHandle,
};
