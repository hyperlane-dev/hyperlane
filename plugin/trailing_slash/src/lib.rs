//! hyperlane-plugin-trailing-slash
//!
//! Zero-allocation SEO canonical URL trailing-slash normalizer and
//! open-redirect-safe redirector middleware plugin for Hyperlane with
//! 16-byte NEON/SSE2 and 8-byte SWAR control-character and backslash
//! validation, file-extension reverse scanning, segment-bounded path rules,
//! stack-buffered HTTP/1.1 `301`/`302`/`307`/`308` wire frames with query
//! preservation and HTTP/2/HTTP/3/HEAD fallbacks, optional canonical `Link`
//! and `X-Canonical-Path` response headers, keep-alive `Context` slot reuse,
//! zero-future synchronous hooks, and 32-stripe atomic telemetry.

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
    uint8x16_t, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    borrow::Cow,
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
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HttpStatus, HttpVersion, LOCATION, Method, Request,
        RequestQuerys, Response, ResponseError, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
