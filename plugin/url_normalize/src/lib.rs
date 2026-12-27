//! hyperlane-plugin-url-normalize
//!
//! Enterprise RFC 3986 URL normalization and canonicalization middleware
//! plugin for Hyperlane with single-pass 16-byte NEON/SSE2 and 8-byte SWAR
//! zero-allocation canonical detection, duplicate-slash collapsing,
//! dot-segment resolution with root clamping, percent-encoding uppercase and
//! unreserved-byte decoding, optional ASCII path lowercasing, trailing-slash
//! normalization, deterministic query-parameter sorting and empty-query
//! stripping, `Rewrite`/`Redirect`/`AuditOnly` modes, stack-buffered
//! HTTP/1.1 redirect and `400` wire frames, segment-bounded exclusions with
//! 256-bit prefilter masks, keep-alive `Context` slot reuse, curated
//! presets, zero-future synchronous hooks, and 32-stripe atomic telemetry.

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

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8,
    vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, Context, HttpStatus, LOCATION,
        Method, Request, RequestQuerys, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
