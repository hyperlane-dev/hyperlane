//! hyperlane-plugin-ssrf-guard
//!
//! Zero-allocation OWASP Server-Side Request Forgery (SSRF) and cloud metadata
//! protection middleware plugin for Hyperlane with 16-byte NEON/SSE2 and 8-byte
//! SWAR URL prefiltering, full anti-obfuscation IPv4/IPv6/IPv4-mapped/NAT64/6to4
//! address classification, cloud IMDS hostname/IP blocking, non-HTTP(S) scheme
//! and userinfo spoofing defense, standalone `validate_target_url` /
//! `inspect_url` validators, 256-bit prefix prefilters, segment-bounded
//! `SsrfGuardPathRule` overrides, `monitor_only` audit mode, frozen HTTP/1.1
//! `400`/`403` wire frames (full + `HEAD`) with HTTP/2/HTTP/3 fallbacks,
//! optional `X-SSRF-Guard` response headers, keep-alive `Context` slot reuse,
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
    uint8x16_t, vceqq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    net::Ipv6Addr,
    slice::from_raw_parts,
    str::{FromStr, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, HttpVersion, Method, Request, RequestHeaders, RequestQuerys, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
