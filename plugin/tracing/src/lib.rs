//! hyperlane-plugin-tracing
//!
//! Lock-free W3C Trace Context (`traceparent`/`tracestate`), `X-Request-Id`,
//! `Server-Timing`, and pluggable [`SpanExporter`] distributed tracing plugin
//! for Hyperlane.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vbicq_u8, vceqq_u8, vcltq_u8, vcombine_u8, vdup_n_u8, vdupq_n_u8,
    vld1_u8, vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8, vsubq_u8,
    vzip1q_u8, vzip2q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadl_epi64, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_srli_epi16, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8,
    _mm_unpacklo_epi8,
};

use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    mem::MaybeUninit,
    process, ptr,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, Context, RequestHeaders, Response, ResponseHeaders, SERVER_TIMING,
        ServerHook, Status, Stream, X_REQUEST_ID,
    },
    lombok_macros::*,
};
