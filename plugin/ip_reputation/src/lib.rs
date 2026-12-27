//! hyperlane-plugin-ip-reputation
//!
//! Enterprise zero-allocation hot-path IPv4/IPv6 CIDR threat-intelligence,
//! threat-score, Tor/VPN/proxy/datacenter classification, and IP reputation
//! enforcement middleware for Hyperlane featuring a compiled O(1) DIR-16 IPv4
//! prefix table and sorted disjoint IPv6 /8 radix CSR lookup, O(1) allowlist
//! bypass, SIMD/SWAR trusted-proxy right-to-left real IP extraction
//! (`X-Forwarded-For`, RFC 7239 `Forwarded`, `X-Real-IP`, `RemoteAddr`),
//! configurable tiered `Allow`/`TagOnly`/`Challenge`/`Block` actions with
//! pre-frozen HTTP/1.1 `429`/`403` wire frames (full + `HEAD`) and HTTP/2/HTTP/3
//! fallback, segment-bounded path exclusions with 256-bit prefilter masks,
//! `X-IP-Reputation-Score` and `X-IP-Reputation-Categories` request tagging,
//! optional `X-IP-Reputation-Action` response echo, `monitor_only` dry-run
//! mode, 5 enterprise presets, keep-alive `Context` summary slot reuse,
//! zero-future synchronous hooks (`-164` / `-2`), and 32-stripe
//! 128-byte-aligned atomic telemetry.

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

pub use {r#const::*, r#enum::*, r#struct::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
    _mm_setzero_si128, _mm_subs_epu8,
};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, HttpVersion, RequestHeaders, Response, ResponseError, ResponseHeaders,
        ServerHook, Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
};
