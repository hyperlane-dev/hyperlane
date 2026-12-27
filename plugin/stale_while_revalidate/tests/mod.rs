mod stale_while_revalidate;

use super::*;

use std::{net::SocketAddr, time::Duration};

use hyperlane::{
    CONTENT_TYPE, HttpStatus, HttpVersion, Request, RequestConfig, ResponseError, Server,
    ServerConfig, ServerControlHook, ServerProtocol,
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        runtime::Runtime,
        time::{sleep, timeout},
    },
};
