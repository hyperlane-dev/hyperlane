mod blue_green;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::OnceLock,
    thread::sleep,
    time::Duration,
};

use {
    super::*,
    hyperlane::{
        COOKIE, Context, Request, RequestConfig, Response, SET_COOKIE, ServerHook, Status, Stream,
        VARY,
    },
    tokio::{
        net::{TcpListener, TcpStream},
        runtime::Runtime,
    },
};
