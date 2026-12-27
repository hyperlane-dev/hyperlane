//! hyperlane-plugin-b3-propagation
//!
//! Zero-allocation hot-path Zipkin B3 Distributed Trace Propagation middleware
//! (`b3` single-header and `X-B3-*` multi-header) with bidirectional W3C
//! `traceparent` bridging, 16-byte NEON/SSE2 and 8-byte SWAR lowercase hex
//! validation, 64-bit/128-bit TraceId padding, deterministic and thread-local
//! `SplitMix64` bps sampling, frozen HTTP/1.1 `400 Bad Request` enforcement,
//! stack `MaybeUninit` formatting, keep-alive `Context` slot reuse, zero-future
//! synchronous hooks, and 32-stripe cache-line-aligned atomic telemetry.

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

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x8_t, uint8x16_t, vand_u8, vandq_u8, vceqq_u8, vcltq_u8, vcombine_u8, vdup_n_u8,
    vdupq_n_u8, vld1_u8, vld1q_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8, vshr_n_u8, vst1q_u8, vsubq_u8,
    vzip1_u8, vzip2_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadl_epi64, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_srli_epi16, _mm_storeu_si128, _mm_sub_epi8, _mm_unpacklo_epi8,
};

use std::{
    array::from_fn,
    cell::Cell,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    process,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, TEXT_PLAIN, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
