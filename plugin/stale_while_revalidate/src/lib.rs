//! hyperlane-plugin-stale-while-revalidate
//!
//! Zero-allocation RFC 5861 `stale-while-revalidate` / `stale-if-error` and
//! RFC 9111 `Cache-Control` directive compiler and middleware plugin for
//! Hyperlane with 16-byte NEON/SSE2 and 8-byte SWAR inspection of existing
//! `Cache-Control` headers, 512-byte stack directive merging, segment-bounded
//! path rules, case-insensitive extension rules, 256-bit prefilter masks,
//! configurable status-code bitmasks, `Set-Cookie` / `Authorization` guards,
//! `Merge` / `Overwrite` / `SkipIfPresent` policies, optional `X-SWR-Rule` /
//! `X-SWR-Action` diagnostics, keep-alive `StaleWhileRevalidateSummary` slot
//! reuse, zero-future synchronous hooks, 5 enterprise presets, and 32-stripe
//! cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vminvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    vshrq_n_u8,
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
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    string::Drain,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

#[cfg(test)]
use std::ptr::copy_nonoverlapping;

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CACHE_CONTROL, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, Method, RequestHeaders, Response, ResponseHeaders, SET_COOKIE,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
