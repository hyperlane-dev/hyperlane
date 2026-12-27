//! hyperlane-plugin-priority-hints
//!
//! Zero-allocation hot-path RFC 9218 Extensible Prioritization Scheme for HTTP
//! (`Priority` Structured Fields Dictionary: `u=<0..=7>`, `i`) middleware for
//! Hyperlane with 16-byte NEON/SSE2 and 8-byte SWAR validation, pre-baked
//! `O(1)` 16-entry canonical header lookup, `PriorityClass` mapping,
//! segment-bounded longest-prefix path rules, `Content-Type` and file-extension
//! auto-classification, `ClientPreferred`/`ServerOverride`/`ClampUrgency` merge
//! policies, keep-alive `Context` slot reuse, SIMD deduplicated `Vary` merging,
//! zero-future synchronous hooks, and 32-stripe cache-line-aligned atomic
//! telemetry with per-urgency counters (`0..=7`).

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
    cmp::Reverse,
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

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, Request, RequestHeaders, Response, ResponseHeaders,
        ServerHook, Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
