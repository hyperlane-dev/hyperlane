//! hyperlane-plugin-hsts
//!
//! Zero-allocation hot-path RFC 6797 HTTP Strict-Transport-Security (HSTS),
//! HSTS Preload, proxy-aware HTTP-to-HTTPS upgrade redirect, and RFC 7838
//! `Alt-Svc` HTTP/3 advertisement middleware plugin for Hyperlane with
//! precompiled headers, 16-byte NEON/SSE2 (+ 8-byte SWAR) host and path CRLF
//! sanitization, frozen HTTP/1.1 redirect wire emission with H2/H3/HEAD
//! fallback, `Enforce` and `Monitor` modes, zero-future synchronous fast paths,
//! and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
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
        ArcAnySendSync, CONTENT_LENGTH, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, HttpVersion, RequestHeaders, RequestQuerys, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
