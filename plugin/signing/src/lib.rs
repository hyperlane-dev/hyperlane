//! hyperlane-plugin-signing
//!
//! Ultra-fast HMAC-SHA256 HTTP request signature verification and anti-replay
//! middleware for Hyperlane with pure-Rust FIPS 180-4 SHA-256, precomputed
//! per-key ipad/opad midstates, `O(1)` multi-key rotation with expiration,
//! zero-allocation streaming canonical signing base, constant-time
//! verification, monotonic clock-skew window guard, 64-way cache-line-aligned
//! sharded nonce replay protection, zero-future synchronous hot path, prebuilt
//! `401` wire responses, and 32-stripe telemetry.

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
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hash::Hasher,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus, Method,
        Request, RequestHeaders, Response, ResponseError, ServerHook, Status, Stream,
        request_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
