//! hyperlane-plugin-canary
//!
//! Deterministic feature-flag, A/B experimentation, and progressive canary
//! rollout middleware for Hyperlane with `XxHash3_64` basis-point sticky
//! bucketing, forced overrides, and `X-Variant`/`Vary` response propagation.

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
    collections::{HashMap, VecDeque},
    hash::Hasher,
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice,
    str::from_utf8_unchecked,
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, COOKIE, Context, Request, RequestHeaders, Response, ResponseHeaders,
        ServerHook, Status, Stream, VARY, XxHash3_64,
    },
    lombok_macros::*,
};
