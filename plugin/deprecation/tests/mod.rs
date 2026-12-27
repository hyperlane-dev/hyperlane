mod deprecation;

use std::{mem::MaybeUninit, net::SocketAddr, str::from_utf8};

use hyperlane::{
    CONTENT_TYPE, Context, HttpStatus, HttpVersion, Method, Request, RequestConfig, ServerHook,
    Status, Stream,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
    },
};

use crate::*;
