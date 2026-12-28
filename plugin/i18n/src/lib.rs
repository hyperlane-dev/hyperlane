//! hyperlane-plugin-i18n
//!
//! Zero-allocation hot-path RFC 4647 / BCP 47 locale negotiation and
//! internationalization middleware for Hyperlane featuring 16-byte NEON/SSE2
//! (+ 8-byte SWAR) `Accept-Language` and `Cookie` scanning, fixed-point `u16`
//! quality weights, configurable multi-source precedence, pre-compiled
//! `HashMapXxHash3_64` locale tables, automatic `ltr`/`rtl` direction
//! detection, frozen `Content-Language` and `Vary` response headers, a
//! zero-copy `I18nCatalog` message lookup helper, zero-future synchronous fast
//! paths, `Enforce`/`Monitor` modes, and 32-stripe cache-line-aligned atomic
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
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{Split, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ACCEPT_LANGUAGE, ArcAnySendSync, CONTENT_LANGUAGE, COOKIE, Context, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory, Method, Request,
        RequestHeaders, Response, ResponseHeaders, ServerHook, Status, Stream, VARY,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
