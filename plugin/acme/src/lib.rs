//! hyperlane-plugin-acme
//!
//! Zero-allocation hot-path RFC 8555 ACME HTTP-01 automated TLS certificate
//! challenge middleware plugin for Hyperlane with 16-byte NEON/SSE2 (+ 8-byte
//! SWAR) Base64URL token validation, 16-shard dynamic challenge store with TTL
//! and stateless account thumbprint mode, pre-baked frozen HTTP/1.1 GET/HEAD
//! wire buffers with HTTP/2 and HTTP/3 fallback, domain host allowlisting,
//! `Enforce` and `Monitor` modes, zero-future synchronous fast path, and
//! 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminq_u8, vminvq_u8,
    vorrq_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_storeu_si128,
    _mm_sub_epi8, _mm_subs_epu8,
};

use std::{
    array::from_fn,
    collections::HashMap,
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, HttpVersion, Method, Response,
        ResponseError, ServerHook, Status, Stream, request_middleware,
    },
    lombok_macros::*,
};
