mod rewrite;

use super::*;

use std::{
    hint::black_box,
    io,
    net::SocketAddr,
    str::{Utf8Error, from_utf8},
    time::{Duration, Instant},
};

use hyperlane::{
    HttpVersion, RequestConfig, Server, ServerConfig, ServerControlHook, ServerError,
    ServerProtocol,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{error::Elapsed, timeout},
    },
};
