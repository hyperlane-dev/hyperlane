//! hyperlane-plugin-server-timing
//!
//! Zero-allocation hot-path W3C Server Timing middleware (`Server-Timing` and
//! optional `Timing-Allow-Origin`) with monotonic nanosecond request timing,
//! custom per-stage metric recording, 16-byte NEON/SSE2 and 8-byte SWAR
//! RFC 7230 token and quoted-string scanning, fixed-point stack `MaybeUninit`
//! fractional millisecond formatting, `AppendExisting` vs `Replace` header
//! merging, segment-bounded path filtering, optional client opt-in gating,
//! keep-alive `Context` slot reuse, zero-future synchronous hooks, and
//! 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vorrq_u8, vqtbl1q_u8, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_and_si128, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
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
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, RequestHeaders,
        Response, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
