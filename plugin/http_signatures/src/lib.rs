//! hyperlane-plugin-http-signatures
//!
//! Zero-allocation hot-path RFC 9421 HTTP Message Signatures (`Signature` and
//! `Signature-Input`) verification and optional response signing middleware
//! for Hyperlane supporting `hmac-sha256`, `hmac-sha512`, and `ed25519` with
//! lock-free thread-cached hot-rotatable key rings, 16-byte NEON/SSE2
//! constant-time comparison and RFC 8941 validation, stack `MaybeUninit`
//! canonical signature-base assembly, monotonic clock-skew window checks,
//! 64-way sharded bounded replay-nonce caching, frozen HTTP/1.1 `401` wire
//! frames, path overrides, zero-future synchronous hooks, and 32-stripe
//! cache-line-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vmaxvq_u8,
    vminvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_xor_si128,
};

use std::{
    any::Any,
    array::from_fn,
    cell::{Ref, RefCell, RefMut},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hash::{BuildHasherDefault, Hasher},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, HashMapXxHash3_64, HttpStatus,
        Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, XxHash3_64, request_middleware, response_middleware,
    },
    lombok_macros::*,
    ring::{
        hmac::{HMAC_SHA256, HMAC_SHA512, Key, Tag, sign},
        signature::{ED25519, Ed25519KeyPair, KeyPair, Signature, UnparsedPublicKey},
    },
};
