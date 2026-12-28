//! hyperlane-plugin-redirect
//!
//! Zero-allocation hot-path URL redirect, canonicalization, and
//! scheme/host/slash normalization middleware for Hyperlane with `O(1)`
//! `HashMapXxHash3_64` exact lookup tables, segment-bounded prefix trie,
//! pre-serialized frozen HTTP/1.1 `301`/`302`/`307`/`308` wire responses with
//! H2/H3/HEAD fallback, HTTPS upgrade (`X-Forwarded-Proto` aware),
//! WWW/apex/fixed host canonicalization, trailing-slash normalization,
//! single-pass query preservation, 16-byte SIMD/SWAR CRLF and open-redirect
//! guards, compile-time and runtime redirect loop prevention, zero-future
//! `ServerHook::try_handle_sync` fast path, and 32-stripe cache-line-aligned
//! telemetry.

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
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::{MaybeUninit, take},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, Context, FORWARDED, HOST, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, LOCATION, Method, Request, RequestHeaders,
        RequestQuerys, Response, ResponseError, ServerHook, Status, Stream, X_FORWARDED_PROTO,
        request_middleware,
    },
    lombok_macros::*,
};
