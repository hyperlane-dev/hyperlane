//! hyperlane-plugin-request-id
//!
//! Zero-allocation hot-path enterprise distributed request ID and correlation
//! ID middleware for Hyperlane featuring monotonic RFC 9562 UUIDv7, Crockford
//! Base32 ULID, Stripe-style prefixed Base62/Hex, and custom ID generators,
//! 16-byte NEON/SSE2 (+ 8-byte SWAR) ASCII sanitization, configurable trust
//! and `400 Bad Request` rejection policies with frozen HTTP/1.1 wire buffers,
//! zero-future synchronous request and response hooks, and 32-stripe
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
    uint8x16_t, vandq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
    vzip1q_u8, vzip2q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
    _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_setzero_si128, _mm_shuffle_epi8};

#[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
use std::arch::x86_64::{_mm_add_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_or_si128};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    process,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
