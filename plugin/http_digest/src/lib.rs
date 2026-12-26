//! hyperlane-plugin-http-digest
//!
//! Zero-allocation hot-path RFC 9530 HTTP Digest Fields (`Content-Digest`,
//! `Repr-Digest`, `Want-Content-Digest`, `Want-Repr-Digest`) verification and
//! signing middleware plugin for Hyperlane with hardware-accelerated
//! SHA-256/SHA-512, `MaybeUninit` stack Base64 encoding, constant-time
//! verification, RFC 8941 structured dictionary parsing, preference
//! negotiation, zero-future synchronous fast paths, and 32-stripe atomic
//! telemetry.

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#type::*};

pub(crate) use {r#fn::*, r#static::*};

use std::{
    array::from_fn,
    error::Error,
    fmt::{self, Display, Formatter},
    mem::MaybeUninit,
    slice,
    str::from_utf8_unchecked,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use {
    hyperlane::{
        CACHE_CONTROL, CONTENT_TYPE, Context, HttpStatus, Method, ResponseError, ServerHook,
        Status, Stream, request_middleware, response_middleware,
    },
    lombok_macros::*,
    ring::digest::{Digest, SHA256, SHA512, digest},
};
