mod method_override;

use std::{collections::VecDeque, io, net::SocketAddr, str::from_utf8, sync::Arc};

use {
    crate::*,
    hyperlane::{
        ArcAnySendSync, Context, HttpVersion, Method, Request, RequestConfig, Response, ServerHook,
        Status, Stream, VARY,
        tokio::{
            self,
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        },
    },
};
