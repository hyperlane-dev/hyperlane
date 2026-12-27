//! hyperlane-plugin-load-shed
//!
//! Ultra-fast CoDel (Controlled Delay) and priority-aware deterministic RED
//! adaptive load shedding middleware for Hyperlane with lock-free sojourn-time
//! control, priority-class progressive shedding, RAII drop-safe tickets,
//! prebuilt HTTP/1.1 `503` wire responses, and 32-stripe cache-line-isolated
//! telemetry.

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
    cell::Cell,
    collections::{HashMap, VecDeque},
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, RETRY_AFTER, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
