mod msgpack_codec;

use std::{
    collections::VecDeque,
    io,
    iter::repeat_n,
    net::SocketAddr,
    str::from_utf8,
    sync::{Arc, OnceLock},
};

use {
    super::*,
    hyperlane::{
        CONTENT_TYPE, Context, HttpStatus, HttpVersion, Method, Request, RequestConfig, Response,
        ServerHook, Status, Stream,
    },
    tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    },
};
