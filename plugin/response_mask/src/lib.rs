//! hyperlane-plugin-response-mask
//!
//! Zero-overhead SIMD PII, PCI-DSS, and secret response body and header
//! redaction middleware plugin for Hyperlane combining 16-byte ARM64 NEON,
//! x86_64 SSE2/SSSE3, and 64-bit SWAR trigger prefiltering, exact Luhn
//! check-digit credit card PAN masking, SSN masking, email local-part
//! redaction, JWT bearer token scrubbing, sensitive JSON key-value redaction
//! with 256-bit first-byte and length prefilters, response header redaction or
//! stripping, MIME and compression gating, `max_scan_bytes` DoS caps,
//! segment-bounded path exclusions, `monitor_only` audit mode, keep-alive
//! summary slot reuse, zero-future synchronous hooks
//! (`#[request_middleware(-161)]` and `#[response_middleware(-5)]`), five
//! enterprise presets, and 32-stripe atomic telemetry.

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

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vcgeq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vqtbl1q_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(test)]
#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{vceqq_u8, vcleq_u8, vorrq_u8};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

#[cfg(all(test, target_arch = "x86_64"))]
use std::arch::x86_64::{__cpuid, _mm_setr_epi8, _mm_shuffle_epi8, _mm_srli_epi16};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_ENCODING, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, Response, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
};
