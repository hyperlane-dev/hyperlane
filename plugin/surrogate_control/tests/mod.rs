mod surrogate_control;

use super::*;

use std::{io, net::SocketAddr, time::Duration};

use hyperlane::{
    HttpStatus, RequestConfig, ResponseError, Server, ServerConfig, ServerControlHook,
    ServerProtocol, Status, Stream,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{error::Elapsed, timeout},
};
