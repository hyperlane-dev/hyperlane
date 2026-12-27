//! hyperlane-plugin-bulkhead
//!
//! High-throughput partitioned adaptive semaphore and bounded-queue bulkhead
//! isolation middleware for Hyperlane with wait-free CAS permit acquisition,
//! zero-thundering-herd FIFO wait queues, deadline eviction, optional
//! AIMD/Vegas adaptive concurrency ceilings, RAII drop-safe permit release,
//! prebuilt HTTP/1.1 `503` wire responses, and cache-line-sharded telemetry.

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
    collections::{HashMap, VecDeque},
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, RETRY_AFTER, Request,
        RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status, Stream,
        tokio::{
            sync::{Notify, futures::Notified},
            time::timeout,
        },
    },
    lombok_macros::*,
};
