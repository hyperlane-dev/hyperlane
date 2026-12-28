//! hyperlane-plugin-accept-patch
//!
//! Zero-allocation RFC 5789 `Accept-Patch`, Linked Data `Accept-Post`, and
//! `Allow` capability enforcement and advertisement middleware plugin for
//! Hyperlane with 6-instruction NEON `vqtbl1q_u8` nibble LUT and 16-byte
//! SSE2/SWAR media-type validation and parameter stripping, pre-frozen
//! HTTP/1.1 `415 Unsupported Media Type` (full + `HEAD`) and `204 No Content`
//! `OPTIONS` wire frames with HTTP/2/HTTP/3 fallbacks, 256-bit prefix
//! prefilter masks, segment-bounded `AcceptPatchPathRule` per-path overrides,
//! `monitor_only` audit mode, `overwrite_existing` response stamping, optional
//! `X-Accept-Patch-Action` diagnostic headers, keep-alive `Context` slot
//! reuse, zero-future synchronous hooks, and 32-stripe atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64,
    vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_subs_epu8,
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
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, HttpVersion, Method, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
