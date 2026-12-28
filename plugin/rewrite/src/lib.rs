//! hyperlane-plugin-rewrite
//!
//! High-performance HTTP URL rewrite and redirect plugin for Hyperlane with
//! canonical host/HTTPS enforcement (`X-Forwarded-Proto` aware), trailing-slash
//! and duplicate-slash normalization, `O(1)` `XxHash3_64` exact tables, prefix
//! strip/rewrite rules, and precompiled regex rules.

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
    uint8x16_t, vandq_u8, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vextq_u8, vget_lane_u64,
    vld1q_u8, vmaxvq_u8, vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_srli_si128,
};

use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error,
    fmt::{self, Display, Formatter},
    hash::{BuildHasherDefault, Hasher},
    mem::{self, MaybeUninit},
    ptr::copy_nonoverlapping,
    slice::{from_raw_parts, from_raw_parts_mut},
    str::from_utf8_unchecked,
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, Context, FORWARDED, HOST, HttpStatus, LOCATION, OK, RequestHeaders,
        RequestQuerys, Response, ResponseError, ServerHook, Status, Stream, X_FORWARDED_PROTO,
    },
    lombok_macros::*,
    regex::{Error, NoExpand, Regex, RegexSet},
};
