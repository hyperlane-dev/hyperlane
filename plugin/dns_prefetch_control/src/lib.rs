//! hyperlane-plugin-dns-prefetch-control
//!
//! Enterprise OWASP and Helmet browser-hardening response header bundle
//! middleware plugin for Hyperlane managing `X-DNS-Prefetch-Control`,
//! `X-Permitted-Cross-Domain-Policies`, `X-Download-Options`,
//! `X-Content-Type-Options`, `Origin-Agent-Cluster`, and optional
//! `X-Hardening-Profile` in a single zero-allocation pass with 256-bit
//! first-byte prefix prefilter masks, segment-bounded path rules, branchless
//! packed `u64` HTML content-type gating, keep-alive `Context` slot reuse,
//! curated presets, zero-future synchronous hooks, and 32-stripe
//! cache-line-aligned atomic telemetry.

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
    any::Any,
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
