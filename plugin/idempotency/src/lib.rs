//! hyperlane-plugin-idempotency
//!
//! Production HTTP `Idempotency-Key` middleware for Hyperlane mutation methods
//! with `XxHash3_64` `(method, path, body)` fingerprinting, 64-way sharded
//! bounded memory storage, pluggable async [`IdempotencyStore`], `InFlight`
//! concurrent duplicate protection, and zero-copy cached response replay.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    array::from_fn,
    collections::VecDeque,
    future::{Future, ready},
    mem::take,
    pin::Pin,
    str::from_utf8,
    sync::{
        Arc, OnceLock, RwLock, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONNECT, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
        Context, DELETE, GET, HEAD, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus,
        Method, OPTIONS, PATCH, POST, PUT, RETRY_AFTER, Request, RequestHeaders, Response,
        ResponseError, ServerHook, Status, Stream, TEXT_EVENT_STREAM, TRACE, TRANSFER_ENCODING,
    },
    lombok_macros::*,
};
