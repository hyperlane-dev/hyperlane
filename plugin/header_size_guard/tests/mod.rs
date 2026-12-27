mod header_size_guard;

use std::{
    collections::VecDeque, io, mem::MaybeUninit, net::SocketAddr, str::from_utf8, sync::Arc,
};

use {
    crate::*,
    hyperlane::{
        ArcAnySendSync, Context, HttpVersion, Method, Request, RequestConfig, Response, ServerHook,
        Status, Stream,
        tokio::{
            self,
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        },
    },
};
