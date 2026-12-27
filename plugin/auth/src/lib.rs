//! hyperlane-plugin-auth
//!
//! Pure-Rust high-performance authentication and RBAC plugin for Hyperlane
//! with HS256 JWT (`kid` rotation, `exp`/`nbf`/`iss`/`aud`), API key and
//! HTTP Basic authenticators, constant-time verification, and extensible
//! async [`Authenticator`] traits.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use std::arch::{
    aarch64::{
        uint8x16_t, uint8x16x4_t, uint32x4_t, vaddq_u32, vandq_u8, vandq_u32, vceqq_u8, vcgeq_u8,
        vcltq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vget_lane_u64, vget_low_u8, vgetq_lane_u32,
        vld1q_u8, vld1q_u32, vmaxvq_u8, vminvq_u8, vorrq_u8, vorrq_u32, vqtbl1q_u8, vqtbl4q_u8,
        vreinterpret_u64_u8, vreinterpretq_u8_u32, vreinterpretq_u16_u8, vreinterpretq_u32_u8,
        vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vshlq_n_u32,
        vshrn_n_u16, vshrq_n_u32, vst1_u8, vst1q_u8, vst1q_u32, vsubq_u8,
    },
    is_aarch64_feature_detected,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_or_si128, _mm_set1_epi8,
};

use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    future::Future,
    io::{self, Write},
    mem::MaybeUninit,
    pin::Pin,
    ptr::copy_nonoverlapping,
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HashSetXxHash3_64, HashSetXxHash3_64Factory, HttpStatus, Request, Response, ResponseError,
        ServerHook, Status, Stream, WWW_AUTHENTICATE, X_API_KEY,
    },
    lombok_macros::*,
    raw_ptr_cast::RawCast,
    serde::{
        Deserialize, Deserializer, Serialize, Serializer,
        de::{self, MapAccess, Visitor},
        ser::SerializeMap,
    },
    serde_json::{Value, from_slice, to_vec, to_writer},
};
