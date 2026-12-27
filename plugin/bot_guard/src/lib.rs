//! hyperlane-plugin-bot-guard
//!
//! Zero-allocation hot-path enterprise bot and scraper mitigation middleware for
//! Hyperlane with a pre-compiled case-insensitive Aho-Corasick `User-Agent` DFA,
//! `O(1)` bitmask header-anomaly and browser-fingerprint scoring, 64-way
//! cache-line-aligned sharded monotonic rate-anomaly tracking, frozen HTTP/1.1
//! `403`/`429` wire responses, zero-future synchronous fast path, and 32-stripe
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

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, uint8x16x4_t, vandq_u8, vcltq_u8, vdupq_n_u8, vextq_u8, vget_lane_u64, vld1q_u8,
    vqtbl1q_u8, vqtbl4q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
    vsubq_u8, vtstq_u8,
};

#[cfg(all(target_arch = "aarch64", test))]
use std::arch::aarch64::{vceqq_u8, vmaxvq_u8, vorrq_u8};

#[cfg(all(target_arch = "x86_64", any(target_feature = "ssse3", test)))]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_and_si128, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16};

#[cfg(all(target_arch = "x86_64", test))]
use std::arch::x86_64::_mm_or_si128;

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    net::{IpAddr, SocketAddr},
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ACCEPT, ACCEPT_LANGUAGE, ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, RETRY_AFTER, Request, RequestHeaders,
        Response, ResponseError, ServerHook, Status, Stream, USER_AGENT, X_FORWARDED_FOR,
        X_REAL_IP, request_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
