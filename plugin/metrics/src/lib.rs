//! hyperlane-plugin-metrics
//!
//! Lock-free atomic Prometheus/OpenMetrics observability plugin for Hyperlane
//! with built-in HTTP request counters, in-flight gauges, fixed-bucket latency
//! histograms, custom metric handles, and a scrapeable `/metrics` endpoint.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    array::from_fn,
    cell::{Cell, RefCell, RefMut},
    collections::VecDeque,
    fmt::{self, Write},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HttpStatus, Request, Response, ResponseError, ServerHook, Status,
        Stream,
    },
    lombok_macros::*,
};
