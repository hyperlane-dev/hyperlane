//! hyperlane-plugin-rpc
//!
//! High-concurrency JSON-RPC 2.0 server plugin for Hyperlane with `XxHash3_64`
//! async method routing, concurrent batch dispatch, extensible interceptors,
//! notification handling, and an opt-in [`ServerHook`].

mod r#const;
mod r#enum;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#trait;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#enum::*, r#struct::*, r#trait::*, r#type::*};

pub(crate) use {
    r#fn::*,
    r#static::*,
    r#type::{PreparedBorrowedCall, PreparedRpcCall, RpcMethodHandler, RpcMethodMap},
};

use std::{
    borrow::Cow,
    cell::{RefCell, RefMut},
    collections::HashMap,
    error::Error,
    fmt::{self, Display, Formatter},
    future::{Future, poll_fn},
    hash::{BuildHasherDefault, Hasher},
    marker::PhantomPinned,
    mem::{MaybeUninit, align_of, size_of},
    pin::Pin,
    ptr,
    str::from_utf8_unchecked,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{self, Poll, Wake, Waker},
};

use {
    hyperlane::{
        APPLICATION_JSON, CONTENT_TYPE, Context, HttpStatus, OK, Response, ResponseError,
        ServerHook, Status, Stream,
    },
    lombok_macros::*,
    serde::{
        Deserialize, Deserializer, Serialize,
        de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
    },
    serde_json::{self, Value, de::SliceRead, from_slice, from_value, to_writer},
};
