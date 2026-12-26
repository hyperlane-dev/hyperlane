//! hyperlane-plugin-sse
//!
//! High-concurrency Server-Sent Events (SSE) framing, 64-way sharded topic
//! pub/sub fan-out, bounded `Last-Event-ID` replay, and zero-allocation
//! streaming heartbeats for Hyperlane.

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
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::{BuildHasherDefault, Hasher},
    mem::{MaybeUninit, take},
    pin::{Pin, pin},
    ptr,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use {
    hyperlane::{
        CACHE_CONTROL, CONTENT_TYPE, Context, ResponseError, Stream,
        tokio::{
            runtime::{Handle, Id},
            select, spawn,
            sync::{
                Notify,
                futures::Notified,
                watch::{self, Receiver, Sender},
            },
            task::JoinHandle,
            time::{Instant, Interval, MissedTickBehavior, interval},
        },
    },
    lombok_macros::*,
};
