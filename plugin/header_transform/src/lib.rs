//! hyperlane-plugin-header-transform
//!
//! Zero-allocation hot-path enterprise request and response header
//! transformation, normalization, and redaction middleware for Hyperlane with
//! pre-compiled `Set`, `Add`, `SetIfMissing`, `Remove`, `RemovePrefix`,
//! `Rename`, and `Redact` rule sets, `O(1)` route, HTTP method, and response
//! status-class bitmask scoping, 16-byte NEON/SSE2 RFC 9110 header validation,
//! zero-future synchronous fast paths, `Active`/`Monitor` modes, and 32-stripe
//! cache-line-aligned atomic telemetry.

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

use std::{
    array::from_fn,
    collections::VecDeque,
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
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8,
    vminvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    hyperlane::{
        Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, Method, RequestHeaders,
        ResponseHeaders, ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
