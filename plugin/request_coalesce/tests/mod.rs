mod request_coalesce;

use std::{
    collections::VecDeque,
    mem::MaybeUninit,
    net::SocketAddr,
    sync::{Arc, MutexGuard, PoisonError, atomic::Ordering},
    time::{Duration, Instant},
};

use {
    super::*,
    hyperlane::{
        AUTHORIZATION, CACHE_CONTROL, COOKIE, Context, HttpVersion, Method, RETRY_AFTER, Request,
        RequestConfig, Response, ServerHook, Status, Stream,
    },
    tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        spawn,
        task::JoinHandle,
        time::sleep,
    },
};
