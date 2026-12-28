//! hyperlane-plugin-maintenance
//!
//! Lock-free atomic maintenance and read-only mode middleware for Hyperlane
//! with zero-restart live switching, path/token bypasses, and prebuilt `503`
//! wire responses.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{uint8x16_t, veorq_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_setzero_si128,
    _mm_xor_si128,
};

use std::{
    collections::{HashMap, VecDeque},
    hint::black_box,
    ptr::read_unaligned,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HashSetXxHash3_64, HashSetXxHash3_64Factory,
        HttpStatus, Method, RETRY_AFTER, Request, RequestHeaders, Response, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
