//! hyperlane-plugin-accept-language-redirect
//!
//! Zero-allocation RFC 9110 §12.5.4 and BCP 47 `Accept-Language` weighted
//! quality locale negotiation and automatic localized URL prefix/subdomain
//! redirect middleware plugin for Hyperlane featuring 16B NEON/SSE2/SWAR
//! header, BCP 47 tag, cookie, and query-param parsers, fixed-point `u16`
//! quality-factor tie-breaking, explicit cookie and query-param override
//! precedence, anti-redirect-loop detection with 256-bit first-byte prefilter
//! masks, query-string preservation, `Vary`/`Content-Language`/sticky
//! `Set-Cookie` response stamping, `Redirect`/`RewriteHeaderOnly`/`MonitorOnly`
//! modes, frozen HTTP/1.1 `301`/`302`/`307`/`308` full and `HEAD` wire frames
//! with HTTP/2 and HTTP/3 fallback, keep-alive summary slot reuse, zero-future
//! synchronous hooks (`#[request_middleware(-179)]` and
//! `#[response_middleware(-87)]`), five enterprise presets, and 32-stripe
//! cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};
use std::{
    array::from_fn,
    error::Error,
    fmt::{self, Display, Formatter},
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{self, AtomicU64, AtomicUsize},
    },
    thread_local,
};

use {
    hyperlane::{
        Context, HttpVersion, Method, Request, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, VARY, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
