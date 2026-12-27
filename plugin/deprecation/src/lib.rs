//! hyperlane-plugin-deprecation
//!
//! Zero-allocation hot-path RFC 9745 (`Deprecation`), RFC 8594 (`Sunset`), and
//! RFC 8288 (`Link`) API lifecycle governance middleware plugin for Hyperlane
//! with exact and segment-bounded prefix rules, HTTP method bitmasks,
//! compile-time IMF-fixdate formatting, frozen HTTP/1.1 `410 Gone` wire
//! responses with HTTP/2 and HTTP/3 fallback, 16-byte NEON/SSE2 and 8-byte
//! SWAR URL/header validation, 512-byte stack `Link` merging, dynamic
//! per-request `Context` marking APIs, zero-future synchronous fast paths, and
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
    uint8x16_t, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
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
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, HttpVersion, Method, Request, Response, ResponseError, ServerHook, Status,
        Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
