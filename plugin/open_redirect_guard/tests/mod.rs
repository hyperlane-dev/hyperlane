mod open_redirect_guard;

use std::{
    collections::{HashMap, VecDeque},
    io,
    mem::MaybeUninit,
    net::SocketAddr,
    str::from_utf8,
    sync::Arc,
};

use {
    crate::*,
    hyperlane::{
        ArcAnySendSync, Context, HOST, HttpVersion, LOCATION, Method, REFERER, Request,
        RequestConfig, Response, ServerHook, Status, Stream,
        tokio::{
            self,
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        },
    },
};
