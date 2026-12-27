//! hyperlane-plugin-signing
//!
//! Ultra-fast HMAC-SHA256 HTTP request signature verification and anti-replay
//! middleware for Hyperlane with pure-Rust FIPS 180-4 SHA-256, precomputed
//! per-key ipad/opad midstates, `O(1)` multi-key rotation with expiration,
//! zero-allocation streaming canonical signing base, constant-time
//! verification, monotonic clock-skew window guard, 64-way cache-line-aligned
//! sharded nonce replay protection, zero-future synchronous hot path, prebuilt
//! `401` wire responses, and 32-stripe telemetry.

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
use std::arch::{
    aarch64::{
        uint8x16_t, uint32x4_t, vaddq_u32, vandq_u8, vbslq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8,
        veorq_u8, vld1q_u8, vld1q_u32, vmaxvq_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8,
        vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32,
        vsha256su1q_u32, vshlq_n_u8, vshrq_n_u8, vst1q_u8, vst1q_u32, vsubq_u8, vuzp1q_u8,
        vuzp2q_u8, vzip1q_u8, vzip2q_u8,
    },
    is_aarch64_feature_detected,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_packus_epi16,
    _mm_set1_epi8, _mm_set1_epi16, _mm_setzero_si128, _mm_slli_epi16, _mm_srli_epi16,
    _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8, _mm_unpacklo_epi8, _mm_xor_si128,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, Method, Request, RequestHeaders, Response, ResponseError, ServerHook, Status,
        Stream, request_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash3_64,
};
