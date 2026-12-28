//! hyperlane-plugin-geo-fence
//!
//! Zero-overhead enterprise geographic perimeter, sanctions/embargo, and
//! data-residency enforcement middleware for Hyperlane with edge/CDN header
//! chain extraction, DIR-16 IPv4 and IPv6 trusted-proxy CIDR anti-spoofing,
//! O(1) 676-bit ISO-3166-1 alpha-2 country bitmaps, 7-bit continent bitmasks,
//! SIMD/binary ASN sets, AllowList/DenyList modes, segment-bounded route
//! overrides with 256-bit prefilters, tiered Allow/TagOnly/Redirect/Challenge/
//! Block actions with frozen HTTP/1.1 full and HEAD wire frames plus H2/H3
//! fallback, monitor-only dry-run mode, 5 enterprise presets, keep-alive
//! Context summary slot reuse, zero-future synchronous hooks (`-166` / `-71`),
//! and 32-stripe 128-byte-aligned atomic telemetry.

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
    uint8x16_t, uint32x4_t, vceqq_u32, vcgeq_u8, vcltq_u8, vdupq_n_u8, vdupq_n_u32, vld1q_u8,
    vld1q_u32, vmaxvq_u8, vmaxvq_u32, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_cmpeq_epi32, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_set1_epi32,
};

use std::{
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{FromStr, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpVersion, LOCATION, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
