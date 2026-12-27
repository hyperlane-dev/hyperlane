//! hyperlane-plugin-audit
//!
//! Tamper-evident SHA-256 hash-chained security audit trail plugin for
//! Hyperlane with bounded ring-buffer storage, pluggable [`AuditSink`] hooks,
//! header redaction, and cryptographic chain verification.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use std::arch::{
    aarch64::{
        uint8x16_t, uint32x4_t, vaddq_u32, vandq_u8, vdupq_n_u8, vld1q_u8, vld1q_u32, vqtbl1q_u8,
        vreinterpretq_u8_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32, vsha256hq_u32,
        vsha256su0q_u32, vsha256su1q_u32, vshrq_n_u8, vst1q_u8, vst1q_u32, vzip1q_u8, vzip2q_u8,
    },
    is_aarch64_feature_detected,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_set1_epi8,
    _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
};

use std::{
    collections::{HashMap, VecDeque},
    mem::MaybeUninit,
    slice::from_raw_parts,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CONNECT, COOKIE, Context, DELETE, GET, HEAD, Method,
        OPTIONS, PATCH, POST, PUT, Request, RequestHeaders, ServerHook, Status, Stream, TRACE,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
};
