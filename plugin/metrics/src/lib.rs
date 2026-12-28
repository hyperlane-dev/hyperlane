//! hyperlane-plugin-metrics
//!
//! Lock-free atomic Prometheus/OpenMetrics observability plugin for Hyperlane
//! with built-in HTTP request counters, in-flight gauges, fixed-bucket latency
//! histograms, custom metric handles, and a scrapeable `/metrics` endpoint.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{uint8x16_t, veorq_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_setzero_si128,
    _mm_xor_si128,
};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    fmt::{self, Write},
    hint::black_box,
    mem::MaybeUninit,
    ptr::{copy_nonoverlapping, read_unaligned},
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HttpStatus, Request, RequestHeaders, Response, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
