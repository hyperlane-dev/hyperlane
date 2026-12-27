//! hyperlane-plugin-early-hints
//!
//! Zero-allocation hot-path HTTP `103 Early Hints` (RFC 8297) and RFC 8288
//! `Link` preload middleware for Hyperlane with `O(1)` exact and
//! segment-bounded prefix trie route matching, pre-serialized frozen HTTP/1.1
//! `103` wire responses, 16-byte SIMD/SWAR header-injection validation,
//! method/`Accept`/`Sec-Fetch-Dest`/XHR/bot gating, per-request bitmask
//! deduplication, zero-future synchronous fast path, optional `2xx` `Link`
//! header injection, and 32-stripe cache-line-aligned telemetry.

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
    uint8x16_t, vaddq_u8, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8,
    vget_lane_u64, vgetq_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vreinterpretq_u64_u8, vshrn_n_u16, vshrq_n_u8, vst1q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_storeu_si128,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice::from_raw_parts,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ACCEPT, ArcAnySendSync, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpVersion,
        Method, Request, RequestHeaders, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, USER_AGENT, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
