//! hyperlane-plugin-alt-svc
//!
//! Zero-allocation hot-path RFC 7838 HTTP Alternative Services (`Alt-Svc` and
//! `Alt-Used`) middleware plugin for Hyperlane with precompiled `Arc<str>`
//! multi-entry headers, HTTP/3 discovery presets, segment-bounded path rules,
//! 16-byte NEON/SSE2 (+ 8-byte SWAR) `Alt-Used` authority validation, pre-baked
//! frozen HTTP/1.1 `421 Misdirected Request` rejection fast path with HTTP/2,
//! HTTP/3, and `HEAD` fallback, keep-alive `Context` slot reuse, zero-future
//! synchronous hooks, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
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
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, HttpVersion, Method, Request,
        RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
