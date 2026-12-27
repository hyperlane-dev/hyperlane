//! hyperlane-plugin-clear-site-data
//!
//! Zero-allocation hot-path W3C `Clear-Site-Data` header middleware plugin for
//! Hyperlane with typed directive bitflags, precompiled frozen header tables,
//! exact and segment-bounded longest-prefix path rules with HTTP method
//! bitmasks, optional query and request header triggers, `2xx`/`3xx` success
//! and W3C §3.1 HTTPS secure-context guards, dynamic `Context` triggers,
//! 16-byte SIMD validation, zero-future synchronous fast paths, and 32-stripe
//! atomic telemetry.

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
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ops::{BitAnd, BitOr, BitOrAssign},
    ptr, slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vminvq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    hyperlane::{
        ArcAnySendSync, Context, Method, Request, RequestHeaders, Response, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
