//! hyperlane-plugin-request-coalesce
//!
//! Zero-overhead singleflight request coalescing and thundering-herd protection
//! middleware plugin for Hyperlane combining a 64-shard cache-line-aligned
//! singleflight table with `XxHash3_64` composite keys (method, path, optional
//! normalized query, configurable `Vary` headers, optional tenant header),
//! configurable per-key waiter caps (`OverflowPolicy::Bypass` or frozen
//! HTTP/1.1 `503`/`429` wire-frame `OverflowPolicy::Reject` with HTTP/2 and
//! HTTP/3 fallback), max in-flight key caps, max coalesced response body caps,
//! follower wait timeouts, optional micro-TTL response share windows,
//! segment-bounded path exclusions with 256-bit first-byte prefilter masks,
//! 16-byte ARM64 NEON, x86_64 SSE2, and 64-bit SWAR case-insensitive
//! `Cache-Control` `no-cache`/`no-store` scanning, `Authorization`/`Cookie`
//! bypass gates, configurable status-code sharing policies isolating `5xx`
//! errors, RAII leader panic cleanup, `X-Coalesce-Status` and
//! `X-Coalesce-Waiters` diagnostic headers, `monitor_only` dry-run mode,
//! keep-alive summary slot reuse, zero-future synchronous hooks
//! (`#[request_middleware(-165)]` and `#[response_middleware(-1)]`), five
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
    any::Any,
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE,
        Context, Method, RETRY_AFTER, Request, RequestHeaders, RequestQuerys, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
    tokio::{
        sync::{Notify, futures::Notified},
        time::timeout,
    },
    twox_hash::XxHash3_64,
};
