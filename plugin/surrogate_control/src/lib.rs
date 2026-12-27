//! hyperlane-plugin-surrogate-control
//!
//! Zero-allocation hot-path W3C Edge Architecture `Surrogate-Control` and
//! `Surrogate-Capability`, Fastly/Varnish `Surrogate-Key` / `Cache-Tag`, and
//! RFC 9213 `CDN-Cache-Control` middleware plugin for Hyperlane with
//! precompiled frozen headers, CDN/browser TTL split, 16-byte NEON/SSE2
//! (+ 8-byte SWAR) token and tag sanitization, longest-prefix segment-bounded
//! path overrides, downstream edge header stripping, zero-future synchronous
//! fast paths, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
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
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, RequestHeaders,
        Response, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
