//! hyperlane-plugin-scheduler
//!
//! Background async interval and 5-field cron job scheduler for Hyperlane
//! featuring lock-free overlap prevention, Tokio task panic isolation,
//! atomic per-job metrics, and graceful shutdown.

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

pub(crate) use {r#fn::*, r#static::*};

use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    error::Error,
    fmt::{self, Display, Formatter},
    future::Future,
    marker::PhantomData,
    pin::{Pin, pin},
    str::SplitAsciiWhitespace,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        HashMapXxHash3_64, HashMapXxHash3_64Factory,
        tokio::{
            select, spawn,
            sync::watch::{self, Receiver, Sender},
            task::{JoinError, JoinHandle},
            time::{Instant, Sleep, sleep_until},
        },
    },
    lombok_macros::*,
};
