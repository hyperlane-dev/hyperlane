//! hyperlane-plugin-session
//!
//! High-concurrency sharded session plugin for Hyperlane with pluggable async
//! [`SessionStore`] traits, optional HMAC-SHA256 signed cookies, dirty-tracked
//! zero-write reads, and session-fixation ID regeneration.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*, r#trait::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcleq_u8, vdupq_n_u8, veorq_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    vshrq_n_u8, vst1q_u8, vtstq_u8, vzip1q_u8, vzip2q_u8,
};
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
    vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128,
    _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8, _mm_xor_si128,
};
use std::{
    array::from_fn,
    cell::{Cell, RefCell, RefMut},
    collections::{HashMap, VecDeque, hash_map::Entry},
    future::Future,
    hash::{BuildHasher, Hasher},
    mem::MaybeUninit,
    pin::Pin,
    process,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, COOKIE, Context, CookieBuilder, RequestHeaders, SET_COOKIE, ServerHook,
        Status, Stream,
    },
    lombok_macros::*,
};
