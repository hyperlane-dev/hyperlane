mod early_data;

use std::{collections::VecDeque, io, net::SocketAddr, str::from_utf8, sync::OnceLock};

use hyperlane::{
    CACHE_CONTROL, CONTENT_TYPE, Context, HttpStatus, HttpVersion, Method, RETRY_AFTER, Request,
    RequestConfig, Response, ServerHook, Status, Stream, VARY,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    },
};

use crate::*;
