//! hyperlane-plugin-ip-filter
//!
//! Zero-allocation IP allowlist/denylist and anti-spoofing client IP extraction
//! plugin for Hyperlane with `/8` radix-indexed IPv4/IPv6 CIDR lookup,
//! IPv4-mapped IPv6 canonicalization, right-to-left trusted proxy peeling, and
//! prebuilt `403 Forbidden` wire responses.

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
    uint8x16_t, uint32x4_t, vandq_u32, vceqq_u8, vcgeq_u32, vcleq_u32, vdupq_n_u8, vdupq_n_u32,
    vget_lane_u64, vld1q_u8, vld1q_u32, vmaxvq_u8, vmaxvq_u32, vorrq_u32, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi32, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_set1_epi32, _mm_xor_si128,
};

use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::{FromStr, from_utf8, from_utf8_unchecked},
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, FORWARDED, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, RequestHeaders, Response, ResponseError, ServerHook,
        Status, Stream, X_FORWARDED_FOR, X_REAL_IP,
    },
    lombok_macros::*,
};
