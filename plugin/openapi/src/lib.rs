//! hyperlane-plugin-openapi
//!
//! OpenAPI 3.1.0 specification builder and zero-allocation interactive docs
//! plugin for Hyperlane serving ETag-cached `/openapi.json` (with `304 Not
//! Modified`) and a self-contained zero-CDN HTML explorer at `/docs`.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    hash::Hasher,
    ptr::copy_nonoverlapping,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, ETAG, HttpStatus, IF_NONE_MATCH,
        Method, OpenApiEndpointMeta, Request, RequestHeaders, Response, ResponseError, ServerHook,
        Status, Stream, XxHash3_64,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
    serde_json::{Map, Value, from_str, to_vec},
};
