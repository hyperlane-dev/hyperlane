//! hyperlane-plugin-proxy-protocol
//!
//! Zero-allocation HAProxy PROXY Protocol v1/v2 binary and ASCII parser,
//! CRC32C TLV validator, trusted-proxy CIDR prefix-mask engine, and RFC 7239
//! `Forwarded`/`X-Forwarded-For` client IP attribution middleware for Hyperlane.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

use std::{
    array::from_fn,
    collections::VecDeque,
    error::Error,
    fmt::{self, Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, FORWARDED, HttpStatus, Request, RequestHeaders,
        Response, ResponseError, ServerHook, Status, Stream, X_FORWARDED_FOR, X_REAL_IP,
    },
    lombok_macros::*,
};
