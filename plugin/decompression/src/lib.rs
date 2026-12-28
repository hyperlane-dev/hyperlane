//! hyperlane-plugin-decompression
//!
//! Zero-allocation bypass request body decompression and zip-bomb defense
//! engine for Hyperlane supporting `gzip`, `deflate`, `br`, `zstd`, and
//! bounded chained multi-encoding with streaming byte and expansion-ratio
//! caps, 16-byte NEON/SSE2 and SWAR header validation, frozen HTTP/1.1
//! `413`/`415`/`400` wire responses with HTTP/2, HTTP/3, and `HEAD` fallback,
//! `Enforce` and `Monitor` modes, route/method scoping, and 32-stripe atomic
//! telemetry.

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

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

use std::{
    array::from_fn,
    cell::{RefCell, RefMut},
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    io::{self, Read},
    mem::MaybeUninit,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

#[cfg(test)]
use std::str::from_utf8;

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vorrq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use {
    brotli::Decompressor,
    flate2::{self, Crc, Decompress, DecompressError, FlushDecompress, read::GzDecoder},
    hyperlane::{
        ArcAnySendSync, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, Context, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, Method, Request, RequestHeaders, Response,
        ResponseError, ServerHook, Status, Stream, request_middleware,
    },
    lombok_macros::*,
    twox_hash::XxHash64,
};
