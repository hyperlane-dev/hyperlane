//! hyperlane-plugin-env
//!
//! Zero-dependency `.env` parser, layered typed environment configuration
//! loader, redacting [`SecretValue`] wrapper, and `HYPERLANE_*` [`ServerConfig`]
//! builder for Hyperlane.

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
    borrow::Cow,
    collections::BTreeMap,
    env,
    error::Error,
    fmt::{self, Debug, Display, Formatter},
    fs, io,
    path::Path,
    str::{Chars, FromStr, from_utf8},
    sync::OnceLock,
    time::Duration,
};

use hyperlane::{
    HashMapXxHash3_64, HashMapXxHash3_64Factory, ServerConfig, ServerProtocol, TlsConfig,
};
