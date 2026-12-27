//! hyperlane-plugin-gateway
//!
//! High-concurrency reverse proxy and API gateway plugin for Hyperlane
//! providing prefix/host routing, allocation-free load balancing
//! (round-robin, weighted, least-connections, power-of-two-choices),
//! circuit breaking, lock-free GCRA rate limiting, extensible interceptors,
//! RFC 9110 hop-by-hop header stripping, and pooled HTTP/1.1 + HTTP/2 forwarding.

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
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    collections::{HashSet, VecDeque},
    fmt::{self, Write},
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    ptr::{copy_nonoverlapping, read_unaligned},
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    http_request::{HttpRequest, HttpResponse, RequestBuilder, RequestError},
    hyperlane::{
        CONNECTION, Context, HOST, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus,
        KEEP_ALIVE, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, Request, RequestQuerys, Response,
        ResponseError, ServerHook, Status, Stream, TRANSFER_ENCODING,
    },
    lombok_macros::*,
};
