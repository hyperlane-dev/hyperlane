mod accept_language_redirect;

use std::{collections::VecDeque, net::SocketAddr};

use {
    super::*,
    hyperlane::{
        Context, HttpVersion, Method, Request, RequestConfig, Response, Server, ServerConfig,
        ServerControlHook, ServerHook, Status, Stream, VARY,
    },
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        spawn,
        task::JoinHandle,
    },
};
