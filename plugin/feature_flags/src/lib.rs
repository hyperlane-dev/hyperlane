//! hyperlane-plugin-feature-flags
//!
//! Zero-allocation-per-request Feature Flags and Progressive Rollout middleware
//! for Hyperlane featuring deterministic `XxHash3_64` basis-point sticky
//! bucketing, independent weighted multi-variant arms, `O(1)` allowlist and
//! blocklist sets, header/query/path-prefix targeting rules, read-optimized
//! hot-reloadable snapshots, route gating with prebuilt HTTP/1.1 wire responses,
//! and cache-line-aligned atomic telemetry.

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
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, COOKIE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, Request, Response, ResponseError,
        ServerHook, Status, Stream, XxHash3_64,
    },
    lombok_macros::*,
};
