//! hyperlane-plugin-waf
//!
//! Zero-allocation compiled Aho-Corasick flat-table DFA Web Application Firewall
//! plugin for Hyperlane with alphabet-compressed state tables, streaming
//! percent-decoding inspection, built-in OWASP rule categories, `Block` and
//! `Monitor` modes, lock-free atomic metrics, and prebuilt `403 Forbidden` wire
//! responses.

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
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Request, Response, ResponseError, ServerHook, Status, Stream, USER_AGENT,
    },
    lombok_macros::*,
};
