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
    ffi::OsStr,
    fmt::Arguments,
    fs::{self, DirEntry, File, FileType},
    io::{self, ErrorKind, Read},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    str::FromStr,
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
