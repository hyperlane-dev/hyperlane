//! hyperlane-plugin-webhook
//!
//! Production inbound HTTP webhook verification plugin for Hyperlane with
//! zero-allocation precomputed-midstate pure-Rust HMAC-SHA256 (`Hex`, `Base64`,
//! and Stripe-style `t=...,v1=...` schemes), per-route secret rotation,
//! timestamp skew enforcement, 64-shard bounded TTL replay-nonce caching, and
//! verified [`WebhookEvent`] `Context` injection.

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
    uint8x16_t, uint8x16x4_t, uint32x4_t, vaddq_u8, vandq_u8, vandq_u32, vbslq_u8, vceqq_u8,
    vcgeq_u8, vcleq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vminq_u8, vminvq_u8, vorrq_u8, vorrq_u32, vqtbl1q_u8, vqtbl4q_u8, vreinterpret_u64_u8,
    vreinterpretq_u8_u32, vreinterpretq_u16_u8, vreinterpretq_u32_u8, vshlq_n_u8, vshlq_n_u32,
    vshrn_n_u16, vshrq_n_u8, vshrq_n_u32, vst1q_u8, vsubq_u8, vuzp1q_u8, vuzp2q_u8, vzip1q_u8,
    vzip2q_u8,
};
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
use std::arch::aarch64::{
    vaddq_u32, vld1q_u32, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32,
    vsha256su1q_u32, vst1q_u32,
};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_packus_epi16,
    _mm_set1_epi8, _mm_set1_epi16, _mm_slli_epi16, _mm_srli_epi16, _mm_storeu_si128, _mm_sub_epi8,
    _mm_unpackhi_epi8, _mm_unpacklo_epi8, _mm_xor_si128,
};
use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    cmp::Reverse,
    collections::{HashMap, VecDeque, hash_map::Entry},
    fmt::{self, Debug, Formatter},
    hash::{BuildHasherDefault, Hasher},
    mem::MaybeUninit,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HttpStatus, RequestHeaders, Response, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
