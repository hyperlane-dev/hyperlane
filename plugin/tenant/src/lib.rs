//! hyperlane-plugin-tenant
//!
//! Multi-tenant resolution and isolation middleware for Hyperlane supporting
//! header, host-subdomain, and path-prefix tenant extraction, `XxHash3_64`
//! registry lookups, pluggable [`TenantResolver`] hooks, and prebuilt error
//! wire responses.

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
    uint8x8_t, uint8x16_t, vandq_u8, vcombine_u8, vdupq_n_u8, vld1_u8, vld1q_u8, vminvq_u8,
    vqtbl1q_u8, vshrq_n_u8,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
    _mm_setzero_si128, _mm_shuffle_epi8, _mm_srli_epi16,
};

#[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    collections::{HashMap, VecDeque},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HOST, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, Request, Response, ResponseError, ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
