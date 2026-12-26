//! hyperlane-cli
//!
//! A command-line tool for Hyperlane framework.
mod command;
mod config;
mod fmt;
mod help;
mod logger;
mod new;
mod template;
mod version;
mod watch;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {
    command::*, config::*, fmt::*, help::*, logger::*, new::*, template::*, version::*, watch::*,
};

pub(crate) use fmt::{FMT_ARG_DOUBLE_DASH, FMT_ARG_FMT, collect_rs_files};

pub(crate) use std::{
    env::args,
    ffi::{OsStr, OsString},
    fmt::Arguments,
    fs::{self, DirEntry, File, FileType},
    io::{self, ErrorKind, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    str::{FromStr, Utf8Error, from_utf8, from_utf8_unchecked},
    sync::atomic::{AtomicUsize, Ordering},
    thread::{self, available_parallelism},
};

#[cfg(target_arch = "aarch64")]
pub(crate) use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
pub(crate) use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

pub(crate) use {
    crate_cli::{UnifiedFmtReport, WorkspaceFormatter},
    log::{
        Level, LevelFilter, Metadata, Record, SetLoggerError, max_level, set_logger, set_max_level,
    },
    lombok_macros::*,
    notify::{Error, Event, RecommendedWatcher, RecursiveMode, Watcher, recommended_watcher},
    tokio::{
        fs::{canonicalize, create_dir_all, write},
        process::{Child, Command},
        signal::ctrl_c,
        sync::watch::{Receiver, Sender, channel, error::RecvError, error::SendError},
        task::{JoinHandle, spawn},
        time::{Duration, sleep},
    },
};
