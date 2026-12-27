//! hyperlane-plugin-env
//!
//! Zero-dependency `.env` parser, layered typed environment configuration
//! loader, redacting [`SecretValue`] wrapper, and `HYPERLANE_*` [`ServerConfig`]
//! builder for Hyperlane.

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
    uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vorrq_u8, vqtbl1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vshrq_n_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    borrow::Cow,
    collections::BTreeMap,
    env,
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    fs, io,
    mem::MaybeUninit,
    num::ParseIntError,
    path::Path,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{FromStr, from_utf8_unchecked},
    sync::OnceLock,
    time::Duration,
};

use hyperlane::{
    HashMapXxHash3_64, HashMapXxHash3_64Factory, ServerConfig, ServerProtocol, TlsConfig,
};
