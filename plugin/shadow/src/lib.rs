//! hyperlane-plugin-shadow
//!
//! Zero-allocation hot-path traffic shadowing and dark-launch mirroring
//! middleware for Hyperlane with deterministic `XxHash3_64` and per-thread
//! `xoroshiro128++` basis-point sampling, a lock-free bounded non-blocking
//! dispatch queue with drop-on-full backpressure, 16-byte NEON/SSE2 header
//! validation, sensitive-header stripping, zero-future synchronous fast path,
//! and 32-stripe atomic telemetry.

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
    collections::HashMap,
    error::Error,
    fmt::{self, Display, Formatter},
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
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
        ArcAnySendSync, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, Method, Request,
        RequestHeaders, RequestQuerys, ServerHook, Status, Stream, request_middleware,
        tokio::sync::mpsc::{self, Receiver, Sender},
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
