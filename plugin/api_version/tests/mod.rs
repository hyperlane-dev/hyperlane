mod api_version;

use std::{collections::VecDeque, io, net::SocketAddr, sync::Arc};

use hyperlane::{
    ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, Context, HttpVersion, Method, Request, RequestConfig,
    ServerHook, Status, Stream, VARY,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    },
};

use crate::*;
