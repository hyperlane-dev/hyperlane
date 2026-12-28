//! hyperlane-plugin-json-depth-guard
//!
//! Zero-DOM single-pass streaming SIMD RFC 8259 JSON DoS and structural depth
//! guard middleware for Hyperlane featuring a 32-byte fixed bitset container
//! stack (up to 256 levels), ARM64 NEON / x86_64 SSE2 / 64-bit SWAR string
//! and `Content-Type` (`application/json` & `+json`) scanners, stack-allocated
//! `XxHash3_64` duplicate-key rejection, segment-bounded route overrides with
//! 256-bit prefilter masks, `monitor_only` mode, `X-Json-Guard-Depth`
//! response headers, keep-alive `Context` summary slot reuse, frozen HTTP/1.1
//! `400`/`413`/`422` full and `HEAD` wire frames, zero-future synchronous
//! hooks (`-184` / `-92`), five enterprise presets, and 32-stripe
//! 128-byte-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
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
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
