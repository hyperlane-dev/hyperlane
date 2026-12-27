//! hyperlane-plugin-quota
//!
//! Ultra-fast multi-tier cost-weighted sliding-quota and usage-metering
//! middleware for Hyperlane with 64-way cache-line-isolated lock-free atomic
//! dual-window accounting, `O(1)` exact and segment-bounded prefix route-cost
//! tables, soft-warning and overage tiers, optional response payload-byte
//! metering, zero-future synchronous hot path, prebuilt `429` wire responses,
//! and 32-stripe cache-line-isolated telemetry.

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
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
