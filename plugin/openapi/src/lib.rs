//! hyperlane-plugin-openapi
//!
//! OpenAPI 3.1.0 specification builder and zero-allocation interactive docs
//! plugin for Hyperlane serving ETag-cached `/openapi.json` (with `304 Not
//! Modified`) and a self-contained zero-CDN HTML explorer at `/docs`.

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
    collections::BTreeMap,
    hash::Hasher,
    str::from_utf8,
    sync::{Arc, OnceLock},
};

use {
    hyperlane::{
        ArcAnySendSync, CACHE_CONTROL, CONTENT_TYPE, Context, ETAG, HttpStatus, IF_NONE_MATCH,
        Method, OpenApiEndpointMeta, Request, RequestHeaders, Response, ResponseError, ServerHook,
        Status, Stream, XxHash3_64, collect_openapi_endpoints, extract_openapi_path_params,
        normalize_openapi_path,
    },
    lombok_macros::*,
    serde::{Deserialize, Serialize},
    serde_json::{Map, Value, from_str, to_vec},
};
