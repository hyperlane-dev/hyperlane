//! hyperlane-plugin-reporting-api
//!
//! Zero-allocation hot-path W3C Reporting API v1 (`Reporting-Endpoints`),
//! Network Error Logging (`NEL`), and browser security/violation report
//! collector middleware for Hyperlane with RFC 8941 Structured Field
//! validation via 16-byte NEON/SSE2 and 8-byte SWAR scanning, precompiled
//! frozen response headers, optional `application/reports+json` and
//! `application/csp-report` ingestion with bounded ring-buffer storage and
//! `ReportSink` callbacks, frozen HTTP/1.1 wire frames, HTTPS secure-context
//! gating, longest-prefix path overrides, zero-future synchronous hooks, and
//! 32-stripe cache-line-aligned atomic telemetry.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vorrq_u8, vqtbl1q_u8, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter, Write},
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Request, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
    serde_json::{Map, Value, from_slice},
};
