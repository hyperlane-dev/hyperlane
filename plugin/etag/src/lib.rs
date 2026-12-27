//! hyperlane-plugin-etag
//!
//! Opt-in automatic ETag and HTTP conditional request middleware for Hyperlane
//! supporting strong and weak `XxHash3_64` tags, zero-allocation `If-None-Match`
//! (`304 Not Modified`), and `If-Match` (`412 Precondition Failed`) optimistic
//! concurrency checks.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x8_t, uint8x16_t, vand_u8, vceqq_u8, vcltq_u8, vcombine_u8, vdup_n_u8, vdupq_n_u8,
    vget_lane_u64, vld1_u8, vld1q_u8, vmaxvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshr_n_u8, vshrn_n_u16, vst1q_u8, vzip1_u8, vzip2_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadl_epi64, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_srli_epi16, _mm_storeu_si128, _mm_unpacklo_epi8,
};

use std::{
    collections::{HashMap, VecDeque},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    str::from_utf8_unchecked,
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, ETAG, HttpStatus, IF_MATCH, IF_NONE_MATCH, Method,
        Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, XxHash3_64,
    },
    lombok_macros::*,
};
