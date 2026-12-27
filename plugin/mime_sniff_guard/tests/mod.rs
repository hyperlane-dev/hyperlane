mod mime_sniff_guard;

use std::{collections::VecDeque, io, net::SocketAddr, sync::Arc};

use {
    crate::*,
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HttpStatus, HttpVersion, Method, Request,
        RequestConfig, ServerHook, Status, Stream,
        tokio::{
            io::AsyncReadExt,
            join,
            net::{TcpListener, TcpStream},
            runtime::Runtime,
        },
    },
};
