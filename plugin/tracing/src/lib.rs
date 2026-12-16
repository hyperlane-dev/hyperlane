//! hyperlane-plugin-tracing
//!
//! Lock-free W3C Trace Context (`traceparent`/`tracestate`), `X-Request-Id`,
//! `Server-Timing`, and pluggable [`SpanExporter`] distributed tracing plugin
//! for Hyperlane.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    process,
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, Context, RequestHeaders, Response, ResponseHeaders, SERVER_TIMING,
        ServerHook, Status, Stream, X_REQUEST_ID,
    },
    lombok_macros::*,
};
