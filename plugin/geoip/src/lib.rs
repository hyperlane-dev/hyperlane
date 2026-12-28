//! hyperlane-plugin-geoip
//!
//! Zero-allocation hot-path IPv4/IPv6 CIDR GeoIP and ASN policy enforcement and
//! header enrichment middleware for Hyperlane with DIR-16 IPv4 fast root
//! lookup, compressed IPv6 radix intervals, 88-byte L1-resident ISO-3166-1
//! alpha-2 country bitset, continent and risk-flag bitmasks, anti-spoofing
//! trusted-proxy header peeling, SIMD/SWAR ASCII validation, frozen HTTP/1.1
//! `451`/`403` wire responses, zero-future synchronous fast path, and 32-stripe
//! atomic telemetry.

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
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::{FromStr, from_utf8_unchecked},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

#[cfg(test)]
use std::str::from_utf8;

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, FORWARDED, HashMapXxHash3_64,
        HashMapXxHash3_64Factory, HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, Method,
        Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status,
        Stream, X_FORWARDED_FOR, X_REAL_IP, request_middleware,
    },
    lombok_macros::*,
};
