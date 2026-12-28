//! hyperlane-plugin-range
//!
//! Zero-allocation hot-path RFC 9110 HTTP Range Requests and Partial Content
//! middleware for Hyperlane supporting automatic `Accept-Ranges: bytes`
//! advertisement, strict `Range: bytes=...` parsing (`start-end`, suffix `-N`,
//! open-ended `start-`), deterministic `multipart/byteranges` framing with
//! bounded max-range DoS guards, strong ETag and HTTP-date `If-Range`
//! validation, prebuilt frozen HTTP/1.1 `416 Range Not Satisfiable` wire
//! responses, 16-byte NEON/SSE2/SWAR ASCII validation, zero-future synchronous
//! fast path, and 32-stripe atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter, Write as _},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ACCEPT_RANGES, ArcAnySendSync, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, Context, ETAG,
        HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus, IF_RANGE, LAST_MODIFIED, Method,
        RANGE, Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, response_middleware,
    },
    lombok_macros::*,
};
