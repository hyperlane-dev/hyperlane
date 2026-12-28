//! hyperlane-plugin-logger
//!
//! A high-concurrency logging plugin for the Hyperlane framework with
//! non-blocking buffered file output, pluggable sinks, plain/JSON formats,
//! and CRLF/ANSI log-forging sanitization.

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

pub use log::LevelFilter;

pub(crate) use {r#fn::*, r#static::*};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vbicq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8,
    vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmplt_epi8, _mm_loadu_si128,
    _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    cell::RefCell,
    collections::HashMap,
    fmt::{self, Debug, Formatter},
    fs::{File, OpenOptions},
    io::{self, BufWriter, Stdout, Write, stdout},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvError, SendError, SyncSender, TrySendError, sync_channel},
    },
    thread::{Builder, JoinHandle},
    thread_local,
    time::Instant,
};

use {
    hyperlane::{
        ArcAnySendSync, CONNECT, Context, DELETE, GET, HEAD, Method, OPTIONS, PATCH, POST, PUT,
        ServerHook, Status, Stream, TRACE,
    },
    log::{Level, Metadata, Record, SetLoggerError, max_level, set_logger, set_max_level},
};
