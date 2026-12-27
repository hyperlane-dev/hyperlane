//! hyperlane-plugin-signed-cookies
//!
//! Zero-allocation hot-path RFC 6265bis signed and key-rotated cookie integrity
//! middleware plugin for Hyperlane with pure-Rust precomputed-midstate stack
//! HMAC-SHA256, `MaybeUninit` Base64URL encoding, constant-time tag
//! verification, 16-byte NEON/SSE2 `Cookie` header parsing, zero-downtime
//! multi-key rotation, `__Host-`/`__Secure-` prefix invariant enforcement,
//! timestamped `max_age` expiration, `Enforce`/`Monitor` modes, zero-future
//! synchronous fast paths, and 32-stripe atomic telemetry.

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

pub use {r#const::*, r#enum::*, r#struct::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    array::from_fn,
    borrow::Cow,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
use std::arch::aarch64::{
    vaddq_u32, vld1q_u32, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32,
    vsha256su1q_u32, vst1q_u32,
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, uint8x16x4_t, uint32x4_t, vandq_u8, vandq_u32, vceqq_u8, vdupq_n_u8, vdupq_n_u32,
    veorq_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8, vorrq_u32, vqtbl1q_u8,
    vqtbl4q_u8, vreinterpret_u64_u8, vreinterpretq_u8_u32, vreinterpretq_u16_u8,
    vreinterpretq_u32_u8, vshlq_n_u32, vshrn_n_u16, vshrq_n_u8, vshrq_n_u32, vst1q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::{
    arch::x86_64::{
        __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
        _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set_epi32,
        _mm_set1_epi8, _mm_set1_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128,
        _mm_xor_si128,
    },
    ptr::read_unaligned,
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, COOKIE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus,
        RequestHeaders, ResponseError, ResponseHeaders, SET_COOKIE, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
