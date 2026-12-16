//! hyperlane-plugin-problem-details
//!
//! RFC 9457 (`application/problem+json`) error response builder and automatic
//! `4xx`/`5xx` normalizer for Hyperlane with a zero-overhead `2xx`/`3xx`
//! fast path.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    collections::{BTreeMap, VecDeque},
    mem::MaybeUninit,
    ptr, slice,
    str::from_utf8,
    sync::OnceLock,
};

use {
    hyperlane::{
        CONTENT_TYPE, Context, HttpStatus, Response, ResponseHeaders, ServerHook, Status, Stream,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
    serde_json::{Error, Value, to_writer},
};
