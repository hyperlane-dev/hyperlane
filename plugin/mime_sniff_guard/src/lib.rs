//! hyperlane-plugin-mime-sniff-guard
//!
//! Zero-allocation MIME-sniffing and polyglot upload defense middleware plugin
//! for Hyperlane featuring automatic `X-Content-Type-Options: nosniff` stamping,
//! O(1) prefix and 16-byte NEON/SSE2/SWAR magic-byte and embedded polyglot
//! detection, optional response MIME verification, segment-bounded path rules
//! with 256-bit prefilter masks, frozen HTTP/1.1 `415 Unsupported Media Type`
//! wire frames with H2/H3/HEAD fallback, keep-alive `MimeSniffGuardSummary`
//! slot reuse, zero-future synchronous hooks, 5 enterprise presets, and
//! 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_setzero_si128, _mm_subs_epu8,
};

use std::{
    any::Any,
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, HttpVersion, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
