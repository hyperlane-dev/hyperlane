//! hyperlane-plugin-bot-guard
//!
//! Zero-allocation hot-path enterprise bot and scraper mitigation middleware for
//! Hyperlane with a pre-compiled case-insensitive Aho-Corasick `User-Agent` DFA,
//! `O(1)` bitmask header-anomaly and browser-fingerprint scoring, 64-way
//! cache-line-aligned sharded monotonic rate-anomaly tracking, frozen HTTP/1.1
//! `403`/`429` wire responses, zero-future synchronous fast path, and 32-stripe
//! atomic telemetry.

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
    net::{IpAddr, SocketAddr},
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use {
    hyperlane::{
        ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, RETRY_AFTER, Request, RequestHeaders,
        Response, ResponseError, ServerHook, Status, Stream, USER_AGENT, X_FORWARDED_FOR,
        X_REAL_IP, request_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
