//! hyperlane-plugin-vary-normalize
//!
//! Zero-allocation hot-path CDN and reverse-proxy cache-hit-ratio optimizer
//! (`Vary` and cache-key header normalization) middleware plugin for Hyperlane
//! with canonical `Accept-Encoding`, `Accept-Language`, and `Save-Data`
//! normalization, `User-Agent` device-class bucketing, stack-buffered outbound
//! `Vary` deduplication, sorting, `Vary: *` dominance, high-cardinality token
//! stripping, 16-byte NEON/SSE2 (+ 8-byte SWAR) scanning, segment-bounded path
//! rules, curated presets, keep-alive `Context` slot reuse, zero-future
//! synchronous hooks, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, Context, RequestHeaders, Response, ResponseHeaders, ServerHook, Status,
        Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
