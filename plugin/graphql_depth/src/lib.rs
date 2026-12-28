//! hyperlane-plugin-graphql-depth
//!
//! Zero-allocation single-pass streaming GraphQL query depth, complexity,
//! alias, directive, batch, and introspection DoS guard middleware for
//! Hyperlane featuring 16-byte NEON/SSE2 and 64-bit SWAR lexer scanning,
//! zero-AST named fragment spread resolution with cycle detection,
//! configurable weighted field complexity multipliers, JSON batch array
//! capping, GraphQL-spec-compliant pre-frozen HTTP/1.1 full and `HEAD`
//! rejection wire frames, `TagOnly` and `monitor_only` modes, 5 enterprise
//! presets, keep-alive `Context` summary slot reuse, zero-future synchronous
//! hooks (`-167` / `-72`), and 32-stripe 128-byte-aligned atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_and_si128, _mm_shuffle_epi8, _mm_srli_epi16};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    any::Any,
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, Method,
        Request, RequestHeaders, RequestQuerys, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
