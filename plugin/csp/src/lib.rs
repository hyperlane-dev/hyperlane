//! hyperlane-plugin-csp
//!
//! Zero-allocation hot-path Content-Security-Policy (CSP Level 3) middleware
//! plugin for Hyperlane with precompiled static directive templates, per-request
//! 128-bit thread-local ChaCha20 CSPRNG stack-allocated 24-byte Base64URL
//! nonces, `strict-dynamic` support, single-pass template splicing,
//! `Reporting-Endpoints` emission, bounded CSP violation report collection
//! (`application/csp-report` and `application/reports+json`), segment-bounded
//! path-prefix policy overrides, `Content-Type` filtering, `Enforce`,
//! `ReportOnly`, and `Monitor` modes, zero-future synchronous fast paths, and
//! 32-stripe cache-line-aligned atomic telemetry.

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

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::{MaybeUninit, take},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, HttpVersion, Method, RequestHeaders, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
    ring::{
        error::Unspecified,
        rand::{SecureRandom, SystemRandom},
    },
    serde_json::{Map, Value, from_slice},
};
