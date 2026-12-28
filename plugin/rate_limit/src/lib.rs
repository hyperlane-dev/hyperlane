//! hyperlane-plugin-rate-limit
//!
//! 64-way sharded lock-free atomic GCRA and fixed-window rate limiter plugin
//! for Hyperlane with extensible [`KeyExtractor`] and [`RateLimitStore`] traits
//! and RFC `RateLimit-*` response headers.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, HashSet, VecDeque},
    fmt::{self, Write},
    hash::{BuildHasherDefault, Hasher},
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, Context, HttpStatus, RETRY_AFTER, Request, RequestHeaders, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, X_FORWARDED_FOR, X_REAL_IP,
    },
    lombok_macros::*,
};
