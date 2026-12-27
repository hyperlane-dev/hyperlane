//! hyperlane-plugin-permissions-policy
//!
//! Zero-allocation hot-path enterprise W3C Permissions-Policy, Cross-Origin
//! Isolation (`COOP`/`COEP`/`CORP`), `Origin-Agent-Cluster`, `Document-Policy`,
//! and Fetch Metadata (`Sec-Fetch-Site`/`Sec-Fetch-Mode`/`Sec-Fetch-Dest`)
//! browser-sandbox middleware for Hyperlane with pre-compiled frozen headers,
//! longest-prefix path overrides, 16-byte NEON/SSE2 SIMD validation, frozen
//! HTTP/1.1 `403 Forbidden` wire buffers, zero-future synchronous request and
//! response hooks, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, vceqq_u8, vcgeq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Method, ORIGIN, Request, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
