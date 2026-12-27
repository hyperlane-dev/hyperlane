//! hyperlane-plugin-hedged-request
//!
//! Enterprise zero-overhead tail-latency cutting Hedged Request Coordinator
//! and token-budgeted retry policy middleware plugin for Hyperlane with
//! lock-free 32-bucket logarithmic latency histograms (`[AtomicU64; 32]` per
//! route tier, `O(1)` `leading_zeros` bucket indexing), live adaptive p95/p99
//! and fixed hedge delays, lock-free sliding-window atomic hedge token budgets
//! (`max_hedge_ratio_bps`) plus `max_inflight_hedges` circuit-breaker caps,
//! safe-method and `Idempotency-Key` gating, upstream `X-Hedge-Attempt`
//! anti-amplification detection, `Cache-Control: no-store` and `X-No-Hedge: 1`
//! opt-out scanning, keep-alive `HedgedRequestSummary` slot reuse, async
//! `HedgedRequestPlugin::execute_hedged` coordinator, zero-future synchronous
//! hooks (`#[request_middleware(-168)]` and `#[response_middleware(-73)]`),
//! five enterprise presets, and 32-stripe atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    future::Future,
    mem::MaybeUninit,
    pin::{Pin, pin},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        Method, Request, RequestHeaders, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware, tokio::select, tokio::time::sleep,
    },
    lombok_macros::*,
};
