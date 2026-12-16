//! hyperlane-plugin-graphql
//!
//! GraphQL over HTTP plugin for Hyperlane with a zero-dependency
//! recursive-descent GraphQL parser, depth and field-count DoS caps,
//! `XxHash3_64` query and mutation resolver registries, and `POST`/`GET`
//! GraphQL-over-HTTP execution.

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
    array::from_fn,
    collections::{BTreeMap, VecDeque},
    hash::Hasher,
    mem::take,
    str::{from_utf8, from_utf8_unchecked},
    sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use {
    hyperlane::{
        CONTENT_TYPE, Context, HashMapXxHash3_64, HashMapXxHash3_64Factory, HttpStatus, Method,
        Request, ResponseError, ServerHook, Status, Stream, XxHash3_64,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
    serde_json::{Error, Map, Number, Value, from_slice, to_writer},
};
