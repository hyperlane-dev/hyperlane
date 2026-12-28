//! hyperlane-plugin-csrf
//!
//! Zero-allocation, constant-time CSRF protection middleware for Hyperlane
//! combining Fetch Metadata (`Sec-Fetch-Site`/`Origin`/`Referer`) guards with
//! HKDF-HMAC-SHA256 signed double-submit cookie & synchronizer tokens and
//! BREACH XOR token masking.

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
    uint8x16_t, vaddq_u8, vandq_u8, vbslq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vcltq_u8, vdupq_n_u8,
    veorq_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8, vorrq_u8, vqtbl1q_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshlq_n_u8, vshrn_n_u16, vshrq_n_u8, vst1q_u8,
    vsubq_u8, vuzp1q_u8, vuzp2q_u8, vzip1q_u8, vzip2q_u8,
};
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vld1q_u32, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vrev32q_u8,
    vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadl_epi64, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_setzero_si128, _mm_srli_epi16, _mm_storeu_si128, _mm_unpacklo_epi8, _mm_xor_si128,
};
use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, COOKIE, COOKIE_DOMAIN, COOKIE_HTTP_ONLY, COOKIE_MAX_AGE,
        COOKIE_PATH, COOKIE_SAME_SITE, COOKIE_SAME_SITE_LAX, COOKIE_SAME_SITE_NONE,
        COOKIE_SAME_SITE_STRICT, COOKIE_SECURE, Context, HOST, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, ORIGIN, REFERER, Request, RequestHeaders,
        ResponseError, SEC_FETCH_SITE, SET_COOKIE, ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
