mod redirect;

use std::{
    collections::VecDeque,
    net::SocketAddr,
    thread::{Scope, ScopedJoinHandle, scope},
};

use hyperlane::{
    Context, FORWARDED, HOST, HttpVersion, Method, Request, RequestConfig, ServerHook, Status,
    Stream, X_FORWARDED_PROTO,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    },
};

use super::*;
