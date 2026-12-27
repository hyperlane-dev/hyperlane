//! hyperlane-plugin-adaptive-timeout
//!
//! Enterprise zero-overhead EWMA and rolling log2-bucket p99 latency-driven
//! dynamic request timeout and deadline budget controller middleware plugin
//! for Hyperlane with lock-free 128-byte cache-line-aligned latency
//! histograms, fixed-point integer math, SWAR client deadline clamping
//! (`X-Request-Timeout` / `Grpc-Timeout` / custom header), keep-alive
//! `Context` slot reuse, `AdaptiveTimeoutPlugin::run_with_budget` async
//! helper, frozen HTTP/1.1 `504 Gateway Timeout` wire frames with H2/H3/HEAD
//! fallback, segment-bounded route rules and exclusions with 256-bit
//! prefilters, zero-future synchronous hooks (`#[request_middleware(-162)]`
//! and `#[response_middleware(-4)]`), five enterprise presets, and 32-stripe
//! atomic telemetry.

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

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    future::Future,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, request_middleware, response_middleware, tokio::time::timeout,
    },
    lombok_macros::*,
};
