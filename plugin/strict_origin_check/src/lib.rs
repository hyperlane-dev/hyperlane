//! hyperlane-plugin-strict-origin-check
//!
//! Zero-allocation hot-path modern cross-origin and CSRF origin verification
//! middleware plugin for Hyperlane combining single-pass `Sec-Fetch-Site`,
//! `Origin`, `Referer`, `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, and
//! `Cookie` header extraction with SIMD/SWAR ASCII case-insensitive origin
//! parsing, default-port normalization (`:80`/`:443`), trusted exact and
//! wildcard subdomain rules (`*.example.com`), segment-bounded path exclusions
//! with 256-bit prefix prefilter masks, frozen HTTP/1.1 `403 Forbidden` wire
//! responses (full and `HEAD`) with HTTP/2 and HTTP/3 fallback, `Vary`
//! stamping, `monitor_only` audit mode, keep-alive summary slot reuse,
//! zero-future synchronous hooks, 5 enterprise presets, and 32-stripe atomic
//! telemetry.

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
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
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

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
