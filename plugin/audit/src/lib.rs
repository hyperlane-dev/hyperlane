//! hyperlane-plugin-audit
//!
//! Tamper-evident SHA-256 hash-chained security audit trail plugin for
//! Hyperlane with bounded ring-buffer storage, pluggable [`AuditSink`] hooks,
//! header redaction, and cryptographic chain verification.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#fn::*, r#struct::*, r#trait::*};

pub(crate) use r#static::*;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use std::arch::{
    aarch64::{
        uint32x4_t, vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8,
        vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    },
    is_aarch64_feature_detected,
};

use std::{
    collections::VecDeque,
    mem::MaybeUninit,
    slice::from_raw_parts,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        AUTHORIZATION, ArcAnySendSync, CONNECT, COOKIE, Context, DELETE, GET, HEAD, Method,
        OPTIONS, PATCH, POST, PUT, Request, ServerHook, Status, Stream, TRACE,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
};
