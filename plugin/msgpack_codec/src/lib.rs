//! hyperlane-plugin-msgpack-codec
//!
//! Zero-dependency MessagePack binary HTTP content-negotiation, streaming
//! structural validator, depth/element/ext-type/size DoS guard, and lossless
//! stack-assisted MessagePack <-> JSON bidirectional transcoding middleware
//! plugin for Hyperlane with NEON/SSE2/SWAR `Content-Type` and `Accept`
//! scanning, full MessagePack specification validation, segment-bounded path
//! rules with 256-bit prefilter masks, `Vary: Accept` and `X-MsgPack-Codec`
//! stamping, `monitor_only` audit mode, keep-alive summary slot reuse, frozen
//! HTTP/1.1 `400`/`406`/`413`/`415` full and `HEAD` wire frames with HTTP/2
//! and HTTP/3 fallback, zero-future synchronous hooks
//! (`#[request_middleware(-175)]` and `#[response_middleware(-83)]`), five
//! enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter, Write},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, HttpStatus, HttpVersion, Method,
        Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
