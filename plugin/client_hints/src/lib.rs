//! hyperlane-plugin-client-hints
//!
//! Zero-allocation hot-path RFC 8942 HTTP Client Hints negotiation and
//! responsive-delivery middleware for Hyperlane with typed `ClientHint`
//! presets, precompiled frozen `Accept-CH`, `Critical-CH`, and
//! `Accept-CH-Lifetime` response headers, zero-alloc SIMD/SWAR incoming
//! hint parsers storing typed `ClientHintsSnapshot` attributes, deduplicated
//! `Vary` merging via 16-byte NEON/SSE2 comma scanning and stack `MaybeUninit`
//! buffers, RFC 8942 §3.1 secure-context enforcement, longest-prefix
//! segment-bounded path rules, zero-future synchronous hooks, and 32-stripe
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

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::{MaybeUninit, replace},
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
        ArcAnySendSync, Context, Request, RequestHeaders, Response, ResponseHeaders, ServerHook,
        Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
