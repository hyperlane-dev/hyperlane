//! hyperlane-plugin-graphql
//!
//! GraphQL over HTTP plugin for Hyperlane with a zero-dependency
//! recursive-descent GraphQL parser, depth and field-count DoS caps,
//! `XxHash3_64` query and mutation resolver registries, and `POST`/`GET`
//! GraphQL-over-HTTP execution.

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

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vminvq_u8, vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    vshrq_n_u8,
};

#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
use std::arch::x86_64::{_mm_shuffle_epi8, _mm_srli_epi16};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8,
    _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    cell::{Ref, RefCell, RefMut},
    collections::{BTreeMap, VecDeque},
    hash::Hasher,
    mem::{MaybeUninit, take},
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, OnceLock, RwLock, RwLockWriteGuard,
        atomic::{AtomicU64, Ordering},
    },
    thread_local,
};

use {
    hyperlane::{
        CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus, Method,
        Request, RequestQuerys, ResponseError, ServerHook, Status, Stream, XxHash3_64,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
    serde_json::{Error, Map, Number, Value, from_slice, to_writer},
};
