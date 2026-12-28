//! hyperlane-plugin-oauth2
//!
//! Zero-allocation hot-path RFC 6749/6750/7662/7636 OAuth 2.0 & OIDC Resource
//! Server middleware plugin for Hyperlane with 16-byte NEON/SSE2 Bearer token
//! extraction, 128-bit pre-compiled scope bitmask authorization, 32-shard
//! cache-line-aligned TTL introspection cache, RFC 7636 PKCE `S256`/`plain`
//! verification, prebuilt RFC 6750 `401`/`403` responses, zero-future
//! synchronous fast paths, `Enforce`/`Monitor` modes, and 32-stripe atomic
//! telemetry.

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

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    future::Future,
    mem::MaybeUninit,
    pin::Pin,
    ptr::read_unaligned,
    str::from_utf8,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8,
    vqtbl1q_u8, vshrq_n_u8, vtstq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_xor_si128,
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CONTENT_TYPE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, Method,
        RequestHeaders, RequestQuerys, Response, ResponseError, ServerHook, Status, Stream,
        WWW_AUTHENTICATE, request_middleware,
    },
    lombok_macros::*,
    ring::digest::{Digest, SHA256, digest},
};
