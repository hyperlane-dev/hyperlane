mod client_hints;

use std::{
    any::Any,
    collections::VecDeque,
    io,
    mem::MaybeUninit,
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

use hyperlane::{
    Context, HttpVersion, Method, Request, RequestConfig, Response, ServerHook, Status, Stream,
    VARY,
    tokio::{
        self,
        net::{TcpListener, TcpStream},
    },
};

use crate::*;
