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

use std::{
    cell::RefCell,
    fmt::{self, Debug, Formatter},
    fs::{File, OpenOptions},
    io::{self, BufWriter, Stdout, Write, stdout},
    str::from_utf8,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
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
