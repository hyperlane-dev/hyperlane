//! hyperlane-plugin-timeout
//!
//! Global and per-prefix request deadline budgets for Hyperlane with
//! `X-Request-Timeout` header clamping, [`RequestDeadline`] context propagation,
//! [`TimeoutPlugin::timeout_future`] async helper, and automatic `504 Gateway Timeout` replies.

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
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    future::Future,
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HttpStatus, Request, RequestHeaders, Response,
        ResponseHeaders, ServerHook, Status, Stream, tokio::time::timeout,
    },
    lombok_macros::*,
};
