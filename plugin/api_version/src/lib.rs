//! hyperlane-plugin-api-version
//!
//! Zero-allocation hot-path RFC 8594 Deprecation, Sunset, and multi-strategy
//! API versioning middleware for Hyperlane supporting configurable path-prefix,
//! custom header, RFC 9110 `Accept` vendor media-type and parameter extraction
//! (16-byte NEON/SSE2/SWAR scanner), and query-parameter resolution over a
//! compiled `HashMapXxHash3_64` version policy table with frozen `Deprecation`,
//! `Sunset`, `Link`, `X-API-Version`, and `Vary` response headers, frozen
//! HTTP/1.1 `410`/`400`/`406` wire rejections with HTTP/2, HTTP/3, and `HEAD`
//! fallback, zero-future synchronous fast paths, `Enforce`/`Monitor` modes,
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

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
    vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    hyperlane::{
        ACCEPT, ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus,
        HttpVersion, Method, Request, RequestHeaders, RequestQuerys, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
