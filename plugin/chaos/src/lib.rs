//! hyperlane-plugin-chaos
//!
//! Zero-allocation hot-path resilience and chaos engineering fault injection
//! engine for Hyperlane with zero-float basis-point `xoroshiro128++` and
//! deterministic `XxHash3_64` sampling, a lock-free `AtomicBool` runtime
//! kill-switch, latency/abort/body-corruption/header fault injection, frozen
//! HTTP/1.1 `500`/`502`/`503`/`504`/`429` wire responses with HTTP/2, HTTP/3,
//! and `HEAD` fallback, 16-byte NEON/SSE2 header validation, zero-future
//! synchronous fast path, and 32-stripe atomic telemetry.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

use std::{
    array::from_fn,
    cell::Cell,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::replace,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vminvq_u8,
    vorrq_u8, vst1q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_storeu_si128, _mm_xor_si128,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware, tokio::time::sleep,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
