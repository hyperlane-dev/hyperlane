//! hyperlane-plugin-health
//!
//! High-concurrency `/healthz`, `/livez`, and `/readyz` health probe plugin for
//! Hyperlane with concurrent async [`HealthCheck`] evaluation, per-probe timeout,
//! TTL snapshot caching, and lock-free graceful drain signaling.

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
    future::Future,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    slice::from_raw_parts,
    sync::{
        Arc, OnceLock, RwLock, RwLockReadGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{self, Poll},
    time::{Duration, Instant},
};

use {
    hyperlane::{
        APPLICATION_JSON, CACHE_CONTROL, CONTENT_TYPE, Context, HttpStatus, Request, ResponseError,
        ServerHook, Status, Stream,
        tokio::{
            sync::{Mutex, MutexGuard},
            time::{Sleep, sleep},
        },
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
};
