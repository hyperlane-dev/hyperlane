//! hyperlane-plugin-content-negotiation
//!
//! Zero-allocation hot-path RFC 9110 proactive content negotiation middleware
//! for Hyperlane supporting `Accept`, BCP-47 `Accept-Language`,
//! `Accept-Encoding`, and `Accept-Charset` with fixed-point `u16` quality
//! factors, 16-byte SIMD/SWAR separator scanning, specificity tie-breaking,
//! bitmask-merged `Vary` headers, frozen HTTP/1.1 `406 Not Acceptable` wire
//! responses, zero-future synchronous fast path, and 32-stripe atomic telemetry.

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
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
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
};

use {
    hyperlane::{
        ACCEPT, ACCEPT_CHARSET, ACCEPT_ENCODING, ACCEPT_LANGUAGE, ArcAnySendSync, CONTENT_LANGUAGE,
        CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus,
        HttpVersion, Method, Request, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
