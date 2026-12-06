mod command;
mod config;
mod fmt;
mod help;
mod logger;
mod new;
mod template;
mod version;

use super::*;

use std::{
    env::{args, temp_dir},
    fs, io,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

#[cfg(unix)]
use std::os::unix::fs::symlink;

use log::{Level, LevelFilter, Log, Metadata, Record, max_level, set_max_level};
