//! hyperlane-plugin-health
//!
//! High-concurrency `/healthz`, `/livez`, and `/readyz` health probe plugin for
//! Hyperlane with concurrent async [`HealthCheck`] evaluation, per-probe timeout,
//! TTL snapshot caching, and lock-free graceful drain signaling.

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

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    future::Future,
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    slice::from_raw_parts,
    sync::{
        Arc, OnceLock, RwLock, RwLockReadGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{self, Poll},
    time::{Duration, Instant},
};

use {
    hyperlane::{
        APPLICATION_JSON, CACHE_CONTROL, CONTENT_TYPE, Context, HttpStatus, Request, ResponseError,
        ServerHook, Status, Stream,
        tokio::{
            sync::{Mutex, MutexGuard},
            time::{Sleep, sleep},
        },
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
};
