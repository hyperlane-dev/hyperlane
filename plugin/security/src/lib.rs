//! hyperlane-plugin-security
//!
//! Zero-allocation security hardening plugin for Hyperlane providing prebuilt
//! security headers, stateless HMAC-SHA256 CSRF protection, host/URI/body/
//! path-traversal guards, and extensible [`SecurityRule`] hooks.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, veorq_u8, vget_lane_u64,
    vld1q_u8, vmaxvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
    vshrn_n_u16, vshrq_n_u8, vst1q_u8, vzip1q_u8, vzip2q_u8,
};
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
    vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::_mm_add_epi8;
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::_mm_shuffle_epi8;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setzero_si128, _mm_srli_epi16,
    _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8, _mm_xor_si128,
};
use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_SECURITY_POLICY, COOKIE, CROSS_ORIGIN_EMBEDDER_POLICY,
        CROSS_ORIGIN_OPENER_POLICY, CROSS_ORIGIN_RESOURCE_POLICY, Context, HOST, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, PERMISSIONS_POLICY, REFERRER_POLICY, Request,
        RequestHeaders, Response, ResponseError, ResponseHeaders, STRICT_TRANSPORT_SECURITY,
        ServerHook, Status, Stream, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS, X_POWERED_BY,
    },
    lombok_macros::*,
};
