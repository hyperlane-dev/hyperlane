//! hyperlane-plugin-replay-guard
//!
//! Enterprise cryptographic anti-replay nonce and timestamp window middleware
//! plugin for Hyperlane with SIMD/SWAR ASCII nonce validation, zero-allocation
//! SWAR Unix timestamp parsing, 64-shard cache-line-aligned bounded replay
//! tables with lazy TTL eviction, scoped WYHASH deduplication, 256-bit prefix
//! prefilter masks, frozen HTTP/1.1 `400`/`401`/`409` wire responses,
//! keep-alive `Context` slot reuse, zero-future synchronous hooks, five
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
    uint8x16_t, vandq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vqtbl1q_u8,
    vshrq_n_u8,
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
    fmt::{self, Debug, Display, Formatter},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HttpStatus, Method, Request,
        RequestHeaders, Response, ResponseError, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
