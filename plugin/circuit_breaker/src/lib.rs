//! hyperlane-plugin-circuit-breaker
//!
//! Lock-free atomic sliding-window HTTP circuit breaker plugin for Hyperlane
//! with route/prefix scoping, configurable failure-status predicates,
//! `Closed -> Open -> HalfOpen` probe gating, and prebuilt `503` responses.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::HashMap,
    fmt::{self, Debug, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HttpStatus, RETRY_AFTER, Response, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
