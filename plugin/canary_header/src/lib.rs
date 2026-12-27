//! hyperlane-plugin-canary-header
//!
//! Zero-allocation hot-path enterprise canary traffic tagging, multi-cohort
//! consistent-hash bucketing, header/cookie override routing, and upstream hint
//! middleware for Hyperlane featuring deterministic `XxHash3_64` Lemire
//! fast-range bucketing (`0..10_000` bps), multi-variant weighted cohorts,
//! SIMD/SWAR header and cookie token validation, 256-bit mixed path
//! include/exclude prefilters, upstream cohort/bucket header injection, `Vary`
//! merging, debug `X-Canary-Trace` echo, precompiled zero-alloc sticky
//! `Set-Cookie` emission, `monitor_only` dry-run mode, 5 enterprise presets,
//! keep-alive `Context` summary slot reuse, zero-future synchronous hooks
//! (`-159` / `-7`), and 32-stripe 128-byte-aligned atomic telemetry.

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
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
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
        ArcAnySendSync, COOKIE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, Request,
        RequestHeaders, Response, ResponseHeaders, SET_COOKIE, ServerHook, Status, Stream, VARY,
        XxHash3_64, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
