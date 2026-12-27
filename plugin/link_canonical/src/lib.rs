//! hyperlane-plugin-link-canonical
//!
//! Enterprise RFC 6596 canonical `Link` response header middleware plugin for
//! Hyperlane (`Link: <https://canonical.example.com/path>; rel="canonical"`)
//! with 16-byte NEON/SSE2 and 8-byte SWAR URL safety sanitization,
//! tracking-parameter stripping, segment-bounded path rules, 256-bit prefix
//! prefilter masks, status and `Content-Type` gating, smart RFC 8288 `Link`
//! header merging, keep-alive `Context` slot reuse, curated presets,
//! zero-future synchronous hooks, and 32-stripe cache-line-aligned atomic
//! telemetry.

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

use std::{
    any::Any,
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcgeq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8,
};

use {
    hyperlane::{
        ArcAnySendSync, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, RequestQuerys, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
