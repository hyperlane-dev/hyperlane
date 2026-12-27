//! hyperlane-plugin-ws-ratelimit
//!
//! Lock-free 64-shard cache-line-aligned WebSocket handshake, concurrent-connection,
//! message-rate, and byte-bandwidth rate-limiting middleware plugin for Hyperlane
//! keyed by client IP (with DIR-16 IPv4/IPv6 trusted-proxy `X-Forwarded-For` /
//! `Forwarded` / `X-Real-IP` peeling), tenant header, or `Sec-WebSocket-Protocol`
//! subprotocol via `XxHash3_64`. Features zero-allocation 16-byte ARM64 NEON,
//! x86_64 SSE2, and 64-bit SWAR WebSocket upgrade and `Sec-WebSocket-Extensions`
//! compression-bomb detection, RAII connection release handles, frame/message-budget
//! and payload-size quota enforcement helpers, origin allowlist and segment-bounded
//! path rules with 256-bit prefilter masks, `monitor_only` audit mode,
//! `Retry-After` and `X-WS-RateLimit-*` response headers, keep-alive context summary
//! slot reuse, frozen HTTP/1.1 `429`/`403`/`503`/`400` full and `HEAD` wire frames
//! with HTTP/2 and HTTP/3 fallback, zero-future synchronous hooks
//! (`#[request_middleware(-172)]` and `#[response_middleware(-79)]`), five
//! enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcgeq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter, Write},
    hash::Hasher,
    mem::MaybeUninit,
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::ParseIntError,
    slice::from_raw_parts,
    str::{FromStr, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::Instant,
};

use {
    hyperlane::{
        ArcAnySendSync, CONNECTION, CONTENT_TYPE, Context, HttpStatus, ORIGIN, RETRY_AFTER,
        Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION,
        ServerHook, Status, Stream, UPGRADE, request_middleware, response_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
