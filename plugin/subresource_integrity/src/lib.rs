//! hyperlane-plugin-subresource-integrity
//!
//! Enterprise W3C Subresource Integrity (SRI) and `Integrity-Policy` /
//! `Integrity-Policy-Report-Only` middleware plugin for Hyperlane with
//! hardware-accelerated SHA-256/384/512 digest computation and constant-time
//! verification, stack SIMD Base64 encoding, 64-shard `XxHash3_64` response
//! digest caching, segment-bounded path and extension rules with 256-bit
//! prefilter masks, keep-alive `Context` summary slot reuse, frozen HTTP/1.1
//! `400`/`403`/`422` full and `HEAD` wire frames, zero-future synchronous
//! hooks (`#[request_middleware(-182)]` and `#[response_middleware(-90)]`),
//! five curated enterprise presets, and 32-stripe cache-line-aligned atomic
//! telemetry.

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

#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
use std::arch::aarch64::{
    vaddq_u32, vld1q_u32, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32,
    vsha256su1q_u32, vst1q_u32,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_xor_si128,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{
    _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_set_epi32, _mm_set1_epi32, _mm_shuffle_epi8,
    _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
use ring::digest::SHA256;

use {
    hyperlane::{
        ArcAnySendSync, Context, Method, RequestHeaders, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
    ring::digest::{Digest, SHA384, SHA512, digest},
    twox_hash::XxHash3_64,
};
