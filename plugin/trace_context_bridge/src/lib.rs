//! hyperlane-plugin-trace-context-bridge
//!
//! Zero-allocation multi-vendor distributed tracing context translator
//! middleware plugin for Hyperlane bridging W3C `traceparent`/`tracestate`,
//! Zipkin B3 (single `b3` and multi `X-B3-*`), AWS X-Ray (`X-Amzn-Trace-Id`),
//! GCP (`X-Cloud-Trace-Context`), and Datadog (`x-datadog-*`) with 16-byte
//! ARM64 NEON / x86_64 SSE2 and 64-bit SWAR hex/decimal parsers,
//! stack-allocated zero-alloc formatters, all-zero trace/span ID rejection,
//! configurable precedence order, deterministic `XxHash3_64` probabilistic
//! head-based sampling (`0..=10_000` bps), fresh 128-bit/64-bit root
//! generation, `tracestate` vendor entry merge and member/byte clamping,
//! bidirectional response header echo, segment-bounded excluded paths with
//! 256-bit prefilter masks, `monitor_only` mode, keep-alive summary slot
//! reuse, zero-future synchronous hooks (`#[request_middleware(-178)]` and
//! `#[response_middleware(-86)]`), five enterprise presets, and 32-stripe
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
    uint8x16_t, vandq_u8, vbslq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vgetq_lane_u64, vld1q_u8,
    vminvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpretq_u64_u8, vshlq_n_u8, vshrq_n_u8, vst1q_u8,
    vsubq_u8, vuzp1q_u8, vuzp2q_u8, vzip1q_u8, vzip2q_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_cvtsi128_si64, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_srli_epi16, _mm_srli_si128, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8,
    _mm_unpacklo_epi8,
};

use std::{
    array::from_fn,
    cell::Cell,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    process,
    ptr::{copy_nonoverlapping, read_unaligned},
    slice::from_raw_parts,
    str::{Split, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory, RequestHeaders,
        ResponseHeaders, ServerHook, Status, Stream, XxHash3_64, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
};
