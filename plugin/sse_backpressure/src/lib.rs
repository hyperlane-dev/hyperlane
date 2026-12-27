//! hyperlane-plugin-sse-backpressure
//!
//! Zero-overhead Server-Sent Events (SSE) stream admission, slow-consumer
//! backpressure, and queue-watermark governor middleware plugin for Hyperlane
//! combining a 64-shard cache-line-aligned stream table keyed by client IP
//! (DIR-16 IPv4 and binary-search IPv6 trusted-proxy `X-Forwarded-For` /
//! `Forwarded` right-to-left peeling), tenant header, or stream topic via
//! `XxHash3_64`, 16-byte ARM64 NEON / x86_64 SSE2 and 64-bit SWAR
//! `Accept: text/event-stream` and `Last-Event-ID` scanning, per-client and
//! global concurrent SSE stream caps with leak-proof RAII permits, bounded
//! ring-buffer queue watermark policies (`DropOldest`, `DropNewest`,
//! `CoalesceLatest`, `DisconnectSlow`), `Last-Event-ID` resume validation and
//! replay-window clamping, heartbeat comment and `retry:` directive framing,
//! `X-Accel-Buffering: no` and `Cache-Control: no-cache, no-transform`
//! response stamping, segment-bounded path rules with 256-bit prefilters,
//! `monitor_only` audit mode, keep-alive summary slot reuse, frozen HTTP/1.1
//! `429`/`503`/`400` full and `HEAD` wire frames with HTTP/2 & HTTP/3
//! fallback, zero-future synchronous hooks (`#[request_middleware(-173)]` and
//! `#[response_middleware(-81)]`), five enterprise presets, and 32-stripe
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
    uint8x16_t, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    any::Any,
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ACCEPT, ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, FORWARDED, HttpStatus,
        RETRY_AFTER, Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, X_FORWARDED_FOR, request_middleware, response_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
