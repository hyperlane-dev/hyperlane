//! hyperlane-plugin-robots
//!
//! Zero-allocation hot-path RFC 9309 Robots Exclusion Protocol, AI crawler
//! governance, and `X-Robots-Tag` middleware for Hyperlane featuring frozen
//! pre-serialized HTTP/1.1 `/robots.txt` wire buffers, `ETag`/`304`
//! conditional serving, host-specific policy overrides, built-in AI crawler
//! presets, compiled `X-Robots-Tag` response rules, 16-byte NEON/SSE2
//! (+ 8-byte SWAR) ASCII case-insensitive User-Agent matching, RFC 9309
//! longest-match (`*` and `$`) crawler enforcement, zero-future synchronous
//! fast paths, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vbicq_u8, vceqq_u8, vcgtq_u8, vcltq_u8, vdupq_n_u8, vextq_u8,
    vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_and_si128, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::{MaybeUninit, take},
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, ETAG, HOST, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus,
        IF_NONE_MATCH, Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, USER_AGENT, request_middleware, response_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
