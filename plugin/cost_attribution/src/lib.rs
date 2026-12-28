//! hyperlane-plugin-cost-attribution
//!
//! Zero-overhead per-tenant and per-route FinOps compute, byte, and API-unit
//! cost metering and chargeback middleware plugin for Hyperlane combining a
//! lock-free 64-shard cache-line-aligned atomic per-tenant ledger, exact
//! fixed-point `u64` micro-credit arithmetic, segment-bounded route-prefix
//! multipliers and unit overrides with 256-bit first-byte prefix masks,
//! ingress/egress KiB byte costs, wall-clock compute-ms duration costs, HTTP
//! status-class weighting, header/cookie/path-segment tenant extraction with
//! 16-byte ARM64 NEON, x86_64 SSE2, and 64-bit SWAR tenant-ID validation,
//! optional soft warning and hard budget ceiling enforcement (`402 Payment
//! Required` / `429 Too Many Requests` frozen HTTP/1.1 full and `HEAD` wire
//! frames plus HTTP/2 and HTTP/3 fallback), chargeback response headers
//! (`X-Request-Cost-Units`, `X-Tenant-Cost-Total`, `X-Cost-Route-Tier`,
//! `X-Cost-Budget-Warning`), snapshot and drain export APIs, `monitor_only`
//! dry-run mode, keep-alive summary slot reuse, zero-future synchronous hooks
//! (`#[request_middleware(-163)]` and `#[response_middleware(-3)]`), five
//! enterprise presets, and 32-stripe atomic telemetry.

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
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::Instant,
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
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, Context, RequestHeaders, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
