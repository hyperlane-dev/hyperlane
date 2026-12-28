//! hyperlane-plugin-payload-encrypt
//!
//! Zero-dependency application-layer HTTP payload AEAD encryption and
//! decryption middleware plugin for Hyperlane implementing pure-Rust RFC 8439
//! ChaCha20-Poly1305 with zero-allocation AAD binding (HTTP method, path, and
//! optional tenant header), active-plus-grace key-id (`kid`) rotation rings,
//! SIMD/SWAR `X-Payload-Enc` and `X-Payload-Nonce` envelope parsing, `Binary`
//! and `Base64Url` wire modes, 32-shard cache-line-aligned sliding-window
//! replay-nonce protection, strict ciphertext size caps, segment-bounded
//! protected and exempt route rules with 256-bit prefilter masks,
//! `RequireEncrypted`/`Opportunistic`/`EncryptResponseOnly`/`MonitorOnly`
//! modes, pre-frozen HTTP/1.1 `400`/`401`/`413`/`422` full and `HEAD` wire
//! frames with HTTP/2 and HTTP/3 fallback, keep-alive summary slot reuse,
//! zero-future synchronous hooks (`#[request_middleware(-177)]` and
//! `#[response_middleware(-85)]`), five enterprise presets, and 32-stripe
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

pub use {r#const::*, r#enum::*, r#struct::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_setzero_si128, _mm_subs_epu8,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONNECT, CONTENT_LENGTH, CONTENT_TYPE, Context, DELETE, GET, HEAD,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, HttpVersion, Method, OPTIONS,
        PATCH, POST, PUT, Request, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, TRACE, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
