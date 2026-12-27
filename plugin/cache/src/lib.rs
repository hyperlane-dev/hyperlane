//! hyperlane-plugin-cache
//!
//! 64-way sharded bounded cache and HTTP response caching plugin for Hyperlane
//! with TTL/byte-budget eviction, single-flight stampede coalescing, pluggable
//! [`CacheStore`] traits, and RFC `Cache-Control`/`Age`/`X-Cache` support.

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
    uint8x16_t, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    borrow::Cow,
    collections::{HashMap, VecDeque},
    future::Future,
    mem::{MaybeUninit, take},
    pin::Pin,
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        AGE, AUTHORIZATION, ArcAnySendSync, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING,
        CONTENT_LENGTH, CONTENT_TYPE, COOKIE, Context, ETAG, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HttpStatus, IF_NONE_MATCH, Request, RequestHeaders,
        RequestQuerys, Response, ResponseError, ResponseHeaders, ServerHook, Status, Stream,
        TRANSFER_ENCODING, VARY,
        tokio::sync::{Notify, futures::Notified},
    },
    lombok_macros::*,
};
