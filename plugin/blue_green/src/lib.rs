//! hyperlane-plugin-blue-green
//!
//! Lock-free atomic Blue/Green deployment router and instant zero-downtime
//! traffic cutover governor for Hyperlane featuring an `AtomicU8` active slot,
//! `AtomicU64` monotonic epoch, `AtomicU16` gradual ramp/drain weight
//! (`0..=10_000` bps), zero-alloc SIMD/SWAR override-header
//! (`X-Deployment-Slot`) and preview-cookie (`hl_slot`) parsing, constant-time
//! preview-token verification with O(1) DIR-16 IPv4 and sorted binary-search
//! IPv6 trusted-CIDR anti-spoofing, deterministic `XxHash3_64` sticky cohort
//! hashing, cooldown-guarded atomic `cutover()` / `rollback()`, automatic
//! rolling-window `5xx` error-rate rollback, 256-bit prefiltered
//! segment-bounded per-route pins, downstream `X-Target-Pool` and
//! `X-Deployment-Color` injection, response `X-Served-By-Slot` / precompiled
//! `Set-Cookie` / `Vary` stamping, `monitor_only` dry-run auditing, keep-alive
//! summary slot reuse, zero-future synchronous hooks
//! (`#[request_middleware(-176)]` and `#[response_middleware(-84)]`), five
//! enterprise presets, and 32-stripe 128-byte-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::ParseIntError,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{FromStr, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU16, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::Instant,
};

use {
    hyperlane::{
        ArcAnySendSync, COOKIE, Context, RequestHeaders, ResponseHeaders, SET_COOKIE, ServerHook,
        Status, Stream, VARY, XxHash3_64, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
