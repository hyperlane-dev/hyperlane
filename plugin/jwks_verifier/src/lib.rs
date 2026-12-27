//! hyperlane-plugin-jwks-verifier
//!
//! Zero-overhead enterprise JWT and JWKS verification middleware for Hyperlane.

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

use std::{
    any::Any,
    array::from_fn,
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    sync::{
        Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

use {
    hyperlane::{
        AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, Context, HttpStatus, HttpVersion,
        Method, Request, RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook,
        Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
    ring::{
        error::Unspecified,
        hmac::{HMAC_SHA256, Key, verify},
        signature::{
            ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
            UnparsedPublicKey,
        },
    },
    serde_json::{Map, Value, from_slice},
    twox_hash::XxHash3_64,
};
