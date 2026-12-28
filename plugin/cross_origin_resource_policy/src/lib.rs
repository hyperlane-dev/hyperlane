//! hyperlane-plugin-cross-origin-resource-policy
//!
//! Zero-allocation hot-path Fetch/WHATWG Cross-Origin-Resource-Policy (`CORP`)
//! enterprise middleware validating `Sec-Fetch-Site`, `Origin`, `Referer`,
//! `Host`, `Sec-Fetch-Mode`, and `Sec-Fetch-Dest` headers against `same-origin`,
//! `same-site`, and `cross-origin` policies with segment-bounded 256-bit
//! prefiltered path overrides, trusted origin/site allowlists, monitor-only
//! audit mode, `Vary: Origin, Sec-Fetch-Site` management, ARM64 NEON /
//! compile-time x86_64 SSE2/SSSE3 / 8-byte SWAR ASCII scanners, frozen HTTP/1.1
//! `403`/`400` full + `HEAD` wire frames, keep-alive `Context` summary slot
//! reuse, zero-future `try_handle_sync` hooks, 5 enterprise presets, and
//! 32-stripe 128-byte cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vmaxvq_u8,
    vminvq_u8, vorrq_u8, vqtbl1q_u8, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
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
        ArcAnySendSync, CONTENT_TYPE, CROSS_ORIGIN_RESOURCE_POLICY, Context, HOST,
        HashMapXxHash3_64, HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Method, ORIGIN, REFERER, Request, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
