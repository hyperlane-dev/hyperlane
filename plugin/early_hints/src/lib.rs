//! hyperlane-plugin-early-hints
//!
//! Zero-allocation hot-path HTTP `103 Early Hints` (RFC 8297) and RFC 8288
//! `Link` preload middleware for Hyperlane with `O(1)` exact and
//! segment-bounded prefix trie route matching, pre-serialized frozen HTTP/1.1
//! `103` wire responses, 16-byte SIMD/SWAR header-injection validation,
//! method/`Accept`/`Sec-Fetch-Dest`/XHR/bot gating, per-request bitmask
//! deduplication, zero-future synchronous fast path, optional `2xx` `Link`
//! header injection, and 32-stripe cache-line-aligned telemetry.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ACCEPT, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpVersion, Method, Request,
        ResponseError, ServerHook, Status, Stream, USER_AGENT, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
