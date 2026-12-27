//! hyperlane-plugin-ip-filter
//!
//! Zero-allocation IP allowlist/denylist and anti-spoofing client IP extraction
//! plugin for Hyperlane with `/8` radix-indexed IPv4/IPv6 CIDR lookup,
//! IPv4-mapped IPv6 canonicalization, right-to-left trusted proxy peeling, and
//! prebuilt `403 Forbidden` wire responses.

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
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::{self, Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::{FromStr, from_utf8},
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, FORWARDED, HashSetXxHash3_64,
        HashSetXxHash3_64Factory, HttpStatus, RequestHeaders, Response, ResponseError, ServerHook,
        Status, Stream, X_FORWARDED_FOR, X_REAL_IP,
    },
    lombok_macros::*,
};
