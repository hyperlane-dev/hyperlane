//! hyperlane-plugin-query-limit-guard
//!
//! Zero-allocation hot-path enterprise OWASP HTTP Query-String and HTTP
//! Parameter Pollution (HPP) DoS Guard middleware for Hyperlane enforcing
//! query byte length, parameter count, key/value byte limits, bracket nesting
//! depth (`a[b][c]`), duplicate-key HPP policies (`Allow`/`Reject`/
//! `AllowListedOnly`), forbidden key denylists, required key checks, ARM64
//! NEON, x86_64 SSE2/SSSE3, and SWAR control-character, NUL, CRLF, and
//! malformed `%XX` smuggling defense, stack-allocated 64-slot `XxHash3_64`
//! duplicate-key table, segment-bounded path overrides with 256-bit prefilter
//! masks, monitor-only audit mode, optional `X-Query-Guard-Status` response
//! header, keep-alive `Context` slot reuse, frozen HTTP/1.1 `400`/`414`/`422`
//! full and `HEAD` wire frames with HTTP/2 and HTTP/3 fallback, five
//! enterprise presets, zero-future synchronous hooks
//! (`#[request_middleware(-183)]` / `#[response_middleware(-91)]`), and
//! 32-stripe 128-byte cache-line-aligned atomic telemetry.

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

#[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setr_epi8, _mm_shuffle_epi8,
    _mm_srli_epi16,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Request, RequestQuerys, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, XxHash3_64, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
