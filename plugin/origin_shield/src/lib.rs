//! hyperlane-plugin-origin-shield
//!
//! Zero-overhead CDN origin shielding and direct-to-origin bypass protection
//! middleware plugin for Hyperlane combining an O(1) DIR-16 IPv4 prefix table
//! and sorted binary-search IPv6 CIDR matcher with loopback exemption,
//! constant-time dual-key shared-secret rotation, optional HMAC-SHA256
//! timestamped anti-replay signature verification with configurable clock skew,
//! flexible verification modes (`CidrOnly`, `SecretOnly`, `CidrAndSecret`,
//! `CidrOrSecret`, `Exempt`), segment-bounded per-route policy overrides with
//! 256-bit first-byte prefix masks, frozen HTTP/1.1 full and `HEAD` rejection
//! wire frames (`403`, stealth `404`/`444`) plus HTTP/2 and HTTP/3 fallback,
//! secret header stripping, internal origin server header scrubbing,
//! `X-Origin-Shield` diagnostic headers, keep-alive summary slot reuse,
//! zero-future synchronous hooks (`#[request_middleware(-169)]` and
//! `#[response_middleware(-76)]`), five enterprise presets, and 32-stripe
//! cache-line-aligned atomic telemetry.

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

pub use {r#const::*, r#enum::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

use std::{
    array::from_fn,
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    net::{AddrParseError, IpAddr, SocketAddr},
    num::ParseIntError,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread_local,
    time::{SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        CONTENT_LENGTH, CONTENT_TYPE, Context, Method, Request, RequestHeaders, Response,
        ResponseError, ResponseHeaders, ServerHook, Status, Stream, request_middleware,
        response_middleware,
    },
    lombok_macros::*,
    ring::hmac::{self, HMAC_SHA256, Key, Tag},
};
