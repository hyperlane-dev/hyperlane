mod adaptive_timeout;

use super::*;

use std::{net::SocketAddr, thread, time::Duration};

use {
    hyperlane::{
        HttpStatus, HttpVersion, Method, RequestConfig, Server, ServerConfig, ServerControlHook,
        ServerHook, Status, Stream,
    },
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::sleep,
    },
};
