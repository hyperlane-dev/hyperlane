//! hyperlane-plugin-cache-status
//!
//! Zero-allocation hot-path RFC 9211 `Cache-Status` structured response header
//! middleware plugin for Hyperlane with a 512-byte stack `MaybeUninit`
//! serializer, pre-baked frozen hit/miss fast paths, 16-byte NEON/SSE2
//! (+ 8-byte SWAR) structured-field token and string validation/escaping,
//! upstream `Cache-Status` list preservation, segment-bounded path overrides,
//! automatic `X-Cache`/`Age`/`Cache-Control` derivation, zero-future
//! synchronous fast paths, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8,
    vqtbl1q_u8, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_setzero_si128, _mm_subs_epu8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::{MaybeUninit, take},
    ptr, slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, Context, Response, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
