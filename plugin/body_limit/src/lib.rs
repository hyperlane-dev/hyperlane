//! hyperlane-plugin-body-limit
//!
//! Zero-allocation granular request payload size enforcement for Hyperlane
//! supporting global limits, per-prefix overrides, per-MIME caps, and
//! prebuilt `413 Payload Too Large` wire responses.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    cmp::Reverse,
    collections::{HashMap, VecDeque},
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_LENGTH, CONTENT_TYPE, Context, HttpStatus, Request, RequestHeaders,
        Response, ResponseError, ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
