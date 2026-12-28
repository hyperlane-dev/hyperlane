//! hyperlane-plugin-negotiate
//!
//! Response negotiation for the Hyperlane framework: a middleware that answers
//! with the content coding the client accepts, and a middleware that answers a
//! conditional request with 304 Not Modified while a validator still matches.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use r#struct::*;

pub(crate) use {r#const::*, r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "neon")]
#[cfg(target_endian = "little")]
use std::arch::aarch64::{
    uint8x16_t, uint32x2_t, uint32x4_t, uint64x2_t, vaddq_u64, vceqq_u8, vcleq_u8, vdup_n_u32,
    vdupq_n_u8, veorq_u64, vextq_u64, vget_lane_u64, vld1q_u8, vld1q_u64, vmaxvq_u8, vmlal_u32,
    vmovn_u64, vmull_u32, vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
    vreinterpretq_u32_u64, vreinterpretq_u64_u8, vreinterpretq_u64_u32, vshlq_n_u64, vshrn_n_u16,
    vshrn_n_u64, vshrq_n_u64, vst1q_u64,
};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi64, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadu_si128, _mm_movemask_epi8, _mm_mul_epu32, _mm_or_si128, _mm_set1_epi8,
    _mm_set1_epi64x, _mm_shuffle_epi32, _mm_slli_epi64, _mm_srli_epi64, _mm_storeu_si128,
    _mm_xor_si128,
};
use std::{
    collections::VecDeque,
    fmt::{self, Debug, Formatter},
    mem::MaybeUninit,
    ptr::{copy_nonoverlapping, read_unaligned},
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::OnceLock,
};

use {
    http_compress::Compress,
    hyperlane::{
        ACCEPT_ENCODING, CACHE_CONTROL, COMMA, CONTENT_ENCODING, CONTENT_TYPE, Context, ETAG,
        HttpStatus, IF_NONE_MATCH, Method, Request, RequestHeaders, Response, ResponseHeaders,
        ServerHook, Status, Stream, TEXT_EVENT_STREAM, VARY, VARY_ACCEPT_ENCODING,
    },
};
