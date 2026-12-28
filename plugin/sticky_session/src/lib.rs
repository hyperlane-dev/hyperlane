//! hyperlane-plugin-sticky-session
//!
//! Zero-allocation HMAC-SHA256-signed consistent-hash sticky upstream affinity
//! cookie middleware plugin for Hyperlane with precomputed HMAC inner/outer
//! midstates, `O(1)` dual-key rotation, constant-time SIMD MAC verification,
//! ARM64 NEON/x86_64 SSE2 `Cookie` header scanning, `O(1)` steady-state
//! weighted consistent bucket selection with dynamic Rendezvous health/drain
//! failover, sliding renewal windows, strict cookie hardening, `Vary: Cookie`
//! merging, keep-alive `Context` slot reuse, zero-future synchronous hooks,
//! five enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, uint8x16x4_t, uint32x4_t, vandq_u32, vceqq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8,
    vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8, vorrq_u32, vqtbl1q_u8, vqtbl4q_u8,
    vreinterpret_u64_u8, vreinterpretq_u8_u32, vreinterpretq_u16_u8, vreinterpretq_u32_u8,
    vshlq_n_u32, vshrn_n_u16, vshrq_n_u32, vst1q_u8,
};

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "sha2",
    target_endian = "little"
))]
use std::arch::aarch64::{
    vaddq_u32, vld1q_u32, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32,
    vsha256su1q_u32, vst1q_u32,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_setzero_si128, _mm_xor_si128,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hint::black_box,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, COOKIE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, Request, RequestHeaders, Response,
        ResponseHeaders, SET_COOKIE, ServerHook, Status, Stream, VARY, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
