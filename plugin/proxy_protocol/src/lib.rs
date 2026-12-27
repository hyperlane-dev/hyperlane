//! hyperlane-plugin-proxy-protocol
//!
//! Zero-allocation HAProxy PROXY Protocol v1/v2 binary and ASCII parser,
//! CRC32C TLV validator, trusted-proxy CIDR prefix-mask engine, and RFC 7239
//! `Forwarded`/`X-Forwarded-For` client IP attribution middleware for Hyperlane.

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
use std::arch::{
    aarch64::{
        __crc32cb, __crc32cd, __crc32ch, __crc32cw, uint8x16_t, vceqq_u8, vdupq_n_u8,
        vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    },
    is_aarch64_feature_detected,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __cpuid, __m128i, _mm_cmpeq_epi8, _mm_crc32_u8, _mm_crc32_u32, _mm_crc32_u64, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::copy_nonoverlapping,
    slice,
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, FORWARDED, HttpStatus, Request, RequestHeaders,
        Response, ResponseError, ServerHook, Status, Stream, X_FORWARDED_FOR, X_REAL_IP,
    },
    lombok_macros::*,
};
