//! hyperlane-plugin-dedup
//!
//! 64-way cache-line-sharded singleflight HTTP request coalescing plugin for
//! Hyperlane that collapses concurrent identical in-flight `GET` and `HEAD`
//! requests into a single leader execution while followers await a lock-free
//! `OnceLock` response broadcast with bounded flights, timeout fallback, panic
//! recovery, prebuilt HTTP/1.1 wire sharing, and atomic telemetry.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    array::from_fn,
    collections::VecDeque,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::Duration,
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
        COOKIE, Context, GET, HEAD, HashMapXxHash3_64, HashMapXxHash3_64Factory, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, Request, RequestQuerys, Response,
        ResponseError, ServerHook, Status, Stream, TRANSFER_ENCODING,
        tokio::{
            sync::{Notify, futures::Notified},
            time::timeout,
        },
    },
    lombok_macros::*,
};
