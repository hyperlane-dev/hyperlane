//! hyperlane-plugin-clickjacking-guard
//!
//! Zero-allocation hot-path enterprise OWASP Clickjacking and UI Redressing
//! defense middleware for Hyperlane combining request-phase Fetch Metadata and
//! `Origin`/`Referer` frame-embedding inspection with response-phase
//! `X-Frame-Options` and `Content-Security-Policy` `frame-ancestors`
//! enforcement, smart stack `MaybeUninit` CSP merging, branchless packed `u64`
//! HTML `Content-Type` filtering, segment-bounded path rules with 256-bit
//! prefilter masks, frozen HTTP/1.1 `403` wire frames with HTTP/2 and HTTP/3
//! fallback, keep-alive `Context` slot reuse, optional `X-Clickjacking-Guard`
//! diagnostic headers, zero-future synchronous hooks, and 32-stripe
//! 128-byte-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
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
        ArcAnySendSync, CONTENT_SECURITY_POLICY, CONTENT_TYPE, Context, HOST, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, REFERER, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, X_FRAME_OPTIONS, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
