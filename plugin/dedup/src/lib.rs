//! hyperlane-plugin-dedup
//!
//! 64-way cache-line-sharded singleflight HTTP request coalescing plugin for
//! Hyperlane that collapses concurrent identical in-flight `GET` and `HEAD`
//! requests into a single leader execution while followers await a lock-free
//! `OnceLock` response broadcast with bounded flights, timeout fallback, panic
//! recovery, prebuilt HTTP/1.1 wire sharing, and atomic telemetry.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vorrq_u8, vqtbl1q_u8, vshrq_n_u8,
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
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::Duration,
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
        COOKIE, Context, GET, HEAD, HashMapXxHash3_64, HashMapXxHash3_64Factory, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, Request, RequestHeaders, RequestQuerys,
        Response, ResponseError, ResponseHeaders, ServerHook, Status, Stream, TRANSFER_ENCODING,
        tokio::{
            sync::{Notify, futures::Notified},
            time::timeout,
        },
    },
    lombok_macros::*,
};
