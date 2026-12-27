//! hyperlane-plugin-method-override
//!
//! Zero-allocation hot-path enterprise HTTP Method Override middleware for
//! Hyperlane with strict source-method gating (`POST`-only default),
//! prioritized header (`X-HTTP-Method-Override`, `X-HTTP-Method`,
//! `X-Method-Override`) and optional `_method` query extraction, 16-byte
//! NEON/SSE2 and 8-byte SWAR RFC 7230 token scanning, canonical target-method
//! bitmasks strictly blocking `TRACE`/`CONNECT` smuggling, segment-bounded
//! path overrides, configurable ignore vs `405`/`400` rejection with frozen
//! HTTP/1.1 wire frames and H2/H3/`HEAD` fallback, keep-alive `Context` slot
//! reuse, deduplicated `Vary` and optional `X-Original-Method` response
//! headers, zero-future synchronous hooks, and 32-stripe atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vminvq_u8, vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ops::{BitAnd, BitOr, BitOrAssign},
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
        HttpStatus, Method, Request, RequestHeaders, RequestQuerys, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
