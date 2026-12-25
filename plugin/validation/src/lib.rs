//! hyperlane-plugin-validation
//!
//! Ultra-fast compiled zero-DOM HTTP request and streaming JSON schema
//! validation middleware for Hyperlane with `O(1)` exact and segment-bounded
//! prefix routing, branchless ReDoS-proof format validators, RFC 9457
//! `application/problem+json` error responses, zero-future synchronous hot
//! path, and 32-stripe cache-line-isolated telemetry.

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
    char::from_u32,
    collections::VecDeque,
    fmt::{self, Display, Formatter},
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, Method, Request, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
