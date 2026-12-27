//! hyperlane-plugin-graceful-drain
//!
//! Zero-allocation hot-path enterprise graceful drain middleware for Hyperlane
//! providing a lock-free atomic drain lifecycle state machine (`Serving`,
//! `SoftDraining`, `HardDraining`, `Drained`) with monotonic epochs and
//! auto-escalation deadlines, HTTP/1.1 `Connection: close` keep-alive pool
//! recycling, frozen `503 Service Unavailable` wire frames (full and `HEAD`)
//! with HTTP/2 and HTTP/3 fallback, 256-bit first-byte exempt path prefilters
//! with segment-bounded prefix matching, method bitmasks, constant-time bypass
//! tokens, 5 enterprise presets, keep-alive `Context` slot reuse, zero-future
//! synchronous hooks (`-150` / `-16`), and 32-stripe 128-byte-aligned atomic
//! telemetry.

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
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::Instant,
};

use {
    hyperlane::{
        ArcAnySendSync, CONNECTION, CONTENT_TYPE, Context, HashSetXxHash3_64, HttpStatus, Method,
        RETRY_AFTER, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
