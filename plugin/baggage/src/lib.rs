//! hyperlane-plugin-baggage
//!
//! Zero-allocation hot-path W3C Baggage distributed context propagation
//! middleware plugin for Hyperlane with 16-byte NEON/SSE2 (+ 8-byte SWAR)
//! token and percent-encoding validation, 512-byte stack `MaybeUninit`
//! serializer, pre-baked frozen HTTP/1.1 `400 Bad Request` fast path with
//! HTTP/2 and HTTP/3 fallback, allowlist/denylist key filtering, keep-alive
//! context slot reuse, zero-future synchronous hooks, and 32-stripe
//! cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_setzero_si128, _mm_subs_epu8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ptr, slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HttpStatus, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
