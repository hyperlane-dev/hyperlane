//! hyperlane-plugin-content-security-nonce
//!
//! Zero-overhead per-request cryptographic Content-Security-Policy (CSP) nonce
//! generator, header injector, and streaming HTML `<script>` / `<style>`
//! auto-nonce stamper plugin for Hyperlane combining CSPRNG-seeded
//! thread-local ChaCha20/SplitMix64-hardened 128-bit/192-bit/256-bit nonce
//! generation, ARM64 NEON `vqtbl4q_u8` / compile-time x86_64 SSSE3 / SWAR
//! stack Base64URL encoding, keep-alive `Context` attribute slot reuse,
//! pre-frozen CSP directive segment splicing (`script-src 'nonce-...'
//! 'strict-dynamic'`, `style-src 'nonce-...'`, `report-to`, `report-uri`,
//! `Reporting-Endpoints`), SIMD `Content-Type: text/html` detection, streaming
//! HTML placeholder replacement (`{{CSP_NONCE}}`) and `<script>` / `<style>`
//! tag `nonce="..."` injection with `max_html_body_bytes` caps,
//! `Enforce`/`ReportOnly`/`MonitorOnly` modes, segment-bounded path rules and
//! exclusions with 256-bit prefilters, zero-future synchronous hooks
//! (`#[request_middleware(-180)]` and `#[response_middleware(-88)]`), five
//! enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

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
    uint8x16_t, uint8x16x4_t, uint32x4_t, vaddq_u32, vceqq_u8, vdupq_n_u8, veorq_u32, vextq_u32,
    vget_lane_u64, vld1q_u8, vld1q_u32, vmaxvq_u8, vorrq_u32, vqtbl4q_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshlq_n_u32, vshrn_n_u16, vshrq_n_u32, vst1q_u8, vst1q_u32,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{
    _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_shuffle_epi8, _mm_subs_epu8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_shuffle_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128,
    _mm_xor_si128,
};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    cmp::Reverse,
    collections::HashMap,
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    mem::MaybeUninit,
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
        ArcAnySendSync, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, Response, ResponseHeaders, ServerHook, Status, Stream,
        request_middleware, response_middleware,
    },
    lombok_macros::*,
    ring::{
        error::Unspecified,
        rand::{SecureRandom, SystemRandom},
    },
};
