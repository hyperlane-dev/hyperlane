//! hyperlane-plugin-idempotency
//!
//! Production HTTP `Idempotency-Key` middleware for Hyperlane mutation methods
//! with `XxHash3_64` `(method, path, body)` fingerprinting, 64-way sharded
//! bounded memory storage, pluggable async [`IdempotencyStore`], `InFlight`
//! concurrent duplicate protection, and zero-copy cached response replay.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque, hash_map::Entry},
    future::{Future, ready},
    mem::{MaybeUninit, take},
    pin::Pin,
    ptr,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, RwLock, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONNECT, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
        Context, DELETE, GET, HEAD, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus,
        Method, OPTIONS, PATCH, POST, PUT, RETRY_AFTER, Request, RequestHeaders, Response,
        ResponseError, ServerHook, Status, Stream, TEXT_EVENT_STREAM, TRACE, TRANSFER_ENCODING,
    },
    lombok_macros::*,
};
