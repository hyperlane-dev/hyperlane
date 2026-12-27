//! hyperlane-plugin-mtls-guard
//!
//! Zero-overhead zero-trust mutual TLS client certificate enforcement middleware
//! for Hyperlane supporting Envoy/Istio `X-Forwarded-Client-Cert` (XFCC) and
//! Nginx/HAProxy/Cloudflare `X-SSL-Client-*` headers, DIR-16 IPv4 + binary-search
//! IPv6 trusted-proxy CIDR anti-spoofing, 16-byte NEON/SSE2 + 64-bit SWAR
//! streaming XFCC/DN/hex scanning, expiration validation, SHA-256 certificate
//! fingerprint pinning and CRL revocation, segment-bounded SPIFFE URI rules,
//! Subject CN/OU/Issuer DN and DNS SAN allowlists, per-route policy overrides,
//! pre-frozen HTTP/1.1 full and `HEAD` `401`/`403` wire frames with H2/H3
//! fallback, downstream identity propagation, keep-alive `Context` slot reuse,
//! zero-future synchronous hooks (`-170` / `-77`), 5 enterprise presets, and
//! 32-stripe 128-byte-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    net::{AddrParseError, IpAddr, SocketAddr},
    num::ParseIntError,
    str::{SplitAsciiWhitespace, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, Method,
        Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
