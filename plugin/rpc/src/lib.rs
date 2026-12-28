//! hyperlane-plugin-rpc
//!
//! High-concurrency JSON-RPC 2.0 server plugin for Hyperlane with `XxHash3_64`
//! async method routing, concurrent batch dispatch, extensible interceptors,
//! notification handling, and an opt-in [`ServerHook`].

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

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*, r#type::*};

pub(crate) use {
    r#fn::*,
    r#static::*,
    r#type::{PreparedBorrowedCall, PreparedRpcCall, RpcMethodHandler, RpcMethodMap},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vcgeq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16, vsubq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_xor_si128,
};

use std::{
    borrow::Cow,
    cell::{RefCell, RefMut},
    collections::HashMap,
    error::Error,
    fmt::{self, Display, Formatter},
    future::{Future, poll_fn},
    hash::{BuildHasherDefault, Hasher},
    marker::PhantomPinned,
    mem::MaybeUninit,
    pin::Pin,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{self, Poll, Wake, Waker},
};

use {
    hyperlane::{
        APPLICATION_JSON, CONTENT_TYPE, Context, HttpStatus, OK, Response, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
    raw_ptr_cast::{InlineStorage, RawPtr},
    serde::{
        Deserialize, Deserializer, Serialize,
        de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
    },
    serde_json::{self, Map, Value, de::SliceRead, from_slice, from_value, to_writer},
};
