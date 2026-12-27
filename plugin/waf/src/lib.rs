//! hyperlane-plugin-waf
//!
//! Zero-allocation compiled Aho-Corasick flat-table DFA Web Application Firewall
//! plugin for Hyperlane with alphabet-compressed state tables, streaming
//! percent-decoding inspection, built-in OWASP rule categories, `Block` and
//! `Monitor` modes, lock-free atomic metrics, and prebuilt `403 Forbidden` wire
//! responses.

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
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8, vtstq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::{
    is_x86_feature_detected,
    x86_64::{
        __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
        _mm_set1_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16,
    },
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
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
        HttpStatus, Request, Response, ResponseError, ServerHook, Status, Stream, USER_AGENT,
    },
    lombok_macros::*,
};
