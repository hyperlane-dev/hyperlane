mod rpc;

use super::*;

use std::{
    collections::VecDeque, io, net::SocketAddr, str::from_utf8, sync::atomic::AtomicUsize,
    thread::spawn,
};

use hyperlane::{
    CONNECTION, HttpVersion, Method, RequestConfig,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    },
};
use serde_json::{Number, json};
