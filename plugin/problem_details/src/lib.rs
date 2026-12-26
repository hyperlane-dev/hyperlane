//! hyperlane-plugin-problem-details
//!
//! RFC 9457 (`application/problem+json`) error response builder and automatic
//! `4xx`/`5xx` normalizer for Hyperlane with a zero-overhead `2xx`/`3xx`
//! fast path.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    collections::{BTreeMap, VecDeque},
    mem::MaybeUninit,
    ptr, slice,
    str::from_utf8,
    sync::OnceLock,
};

use {
    hyperlane::{
        CONTENT_TYPE, Context, HttpStatus, Response, ResponseHeaders, ServerHook, Status, Stream,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
    serde_json::{Error, Value, to_writer},
};
