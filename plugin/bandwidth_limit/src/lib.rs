//! hyperlane-plugin-bandwidth-limit
//!
//! Zero-overhead lock-free token-bucket bandwidth shaping and byte-pacing
//! middleware plugin for Hyperlane combining 32-stripe cache-line-aligned
//! atomic GCRA per-client, per-route, and global byte limiters with integer
//! nanosecond arithmetic, request body size and rate pre-checks, response
//! body pacing and rejection (`429 Too Many Requests` / `509 Bandwidth Limit
//! Exceeded` frozen HTTP/1.1 wire frames with `Retry-After`,
//! `X-Bandwidth-Limit`, and `X-Bandwidth-Remaining` plus HTTP/2 and HTTP/3
//! fallback), segment-bounded path exclusions and per-prefix custom rules with
//! 256-bit prefix masks, SIMD/SWAR ASCII case-insensitive MIME targeting,
//! `monitor_only` audit mode, keep-alive summary slot reuse, zero-future
//! synchronous hooks (`#[request_middleware(-158)]` and
//! `#[response_middleware(-8)]`), five enterprise presets, and 32-stripe
//! atomic telemetry.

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

use std::{
    array::from_fn,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter, Write},
    mem::{MaybeUninit, swap},
    net::{IpAddr, SocketAddr},
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, RequestHeaders, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
    tokio::time::sleep,
};
