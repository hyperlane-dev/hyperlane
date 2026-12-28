//! hyperlane-plugin-csp
//!
//! Zero-allocation hot-path Content-Security-Policy (CSP Level 3) middleware
//! plugin for Hyperlane with precompiled static directive templates, per-request
//! 128-bit thread-local ChaCha20 CSPRNG stack-allocated 24-byte Base64URL
//! nonces, `strict-dynamic` support, single-pass template splicing,
//! `Reporting-Endpoints` emission, bounded CSP violation report collection
//! (`application/csp-report` and `application/reports+json`), segment-bounded
//! path-prefix policy overrides, `Content-Type` filtering, `Enforce`,
//! `ReportOnly`, and `Monitor` modes, zero-future synchronous fast paths, and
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
    int16x8_t, uint8x16_t, uint8x16x4_t, uint16x8_t, uint32x4_t, vaddq_u32, vandq_u16, veorq_u32,
    vextq_u32, vld1q_s16, vld1q_u8, vld1q_u16, vld1q_u32, vorrq_u8, vorrq_u32, vqtbl1q_u8,
    vqtbl4q_u8, vreinterpretq_u8_u16, vreinterpretq_u16_u8, vshlq_n_u32, vshlq_u16, vshrq_n_u32,
    vst1q_u8, vst1q_u32,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_loadu_si128, _mm_or_si128, _mm_shuffle_epi32, _mm_slli_epi32,
    _mm_srli_epi32, _mm_storeu_si128, _mm_xor_si128,
};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::{MaybeUninit, take},
    ptr::{copy_nonoverlapping, read_unaligned},
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, HttpVersion, Method, RequestHeaders, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
    ring::{
        error::Unspecified,
        rand::{SecureRandom, SystemRandom},
    },
    serde_json::{Map, Value, from_slice},
};
