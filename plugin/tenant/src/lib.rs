//! hyperlane-plugin-tenant
//!
//! Multi-tenant resolution and isolation middleware for Hyperlane supporting
//! header, host-subdomain, and path-prefix tenant extraction, `XxHash3_64`
//! registry lookups, pluggable [`TenantResolver`] hooks, and prebuilt error
//! wire responses.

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
    collections::{HashMap, VecDeque},
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CONTENT_TYPE, Context, HOST, HashMapXxHash3_64, HashMapXxHash3_64Factory,
        HttpStatus, Request, Response, ResponseError, ServerHook, Status, Stream,
    },
    lombok_macros::*,
};
