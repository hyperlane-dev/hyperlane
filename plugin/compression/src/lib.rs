//! hyperlane-plugin-compression
//!
//! Full-duplex opt-in compression middleware for Hyperlane combining bounded
//! request body decompression (`gzip`, `deflate`, `br`) with automatic
//! `Accept-Encoding` response negotiation, MIME filtering, and `Vary` merging.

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
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8,
};

use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{Arc, OnceLock},
};

use {
    http_compress::Compress,
    hyperlane::{
        ACCEPT_ENCODING, ArcAnySendSync, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH,
        CONTENT_TYPE, Context, HttpStatus, Request, RequestHeaders, Response, ResponseError,
        ResponseHeaders, ServerHook, Status, Stream, VARY, VARY_ACCEPT_ENCODING,
    },
    lombok_macros::*,
};
