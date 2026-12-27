//! hyperlane-plugin-tus
//!
//! Zero-allocation bypass TUS 1.0.0 resumable upload protocol engine for
//! Hyperlane supporting `creation`, `creation-with-upload`, `termination`,
//! `checksum` (`sha256` and `crc32`), and `expiration` extensions with a
//! 32-shard cache-aligned in-memory session store, NEON/SSE2/SWAR header
//! and base64 metadata validation, frozen HTTP/1.1 wire responses with
//! HTTP/2, HTTP/3, and `HEAD` fallback, `Enforce` and `Monitor` modes,
//! pluggable lifecycle observers, and 32-stripe atomic telemetry.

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

use std::{
    array::from_fn,
    borrow::Cow,
    collections::HashMap,
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, Context, HashMapXxHash3_64,
        HttpStatus, HttpVersion, LOCATION, Method, Request, RequestHeaders, Response,
        ResponseError, ServerHook, Status, Stream, request_middleware,
    },
    lombok_macros::*,
    ring::digest::{Digest, SHA256, digest},
    twox_hash::XxHash64,
};
