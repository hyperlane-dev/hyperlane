//! hyperlane-plugin-concurrency
//!
//! Lock-free atomic global and per-route-prefix in-flight concurrency limiter
//! and adaptive load-shedding plugin for Hyperlane with optional bounded
//! `tokio::sync::Semaphore` queuing, leak-proof RAII `Context` permits, and
//! prebuilt `503 Service Unavailable` wire responses.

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
    cell::{Cell, RefCell, RefMut},
    cmp::Reverse,
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::AccessError,
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, RETRY_AFTER, Response, ResponseError, ServerHook, Status, Stream,
        tokio::{
            sync::{OwnedSemaphorePermit, Semaphore},
            time::timeout,
        },
    },
    lombok_macros::*,
};
