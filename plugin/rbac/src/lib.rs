//! hyperlane-plugin-rbac
//!
//! Ultra-fast compiled transitive-DAG 256-bit bitset RBAC and ABAC policy
//! authorization middleware for Hyperlane with `O(1)` exact and
//! segment-bounded prefix routing, deny-overrides-allow semantics, zero-alloc
//! role extraction, zero-future synchronous hot path, prebuilt `401`/`403`
//! wire responses, and 32-stripe cache-line-isolated telemetry.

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
    collections::VecDeque,
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus, Method,
        Request, Response, ResponseError, ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
