//! hyperlane-plugin-static-files
//!
//! High-performance static file serving plugin for Hyperlane with path-traversal
//! defense, Hyperlane [`FileExtension`] MIME detection, 64-way sharded hot-file
//! caching, `.br`/`.gz` precompressed sidecars, `ETag`/`304`, RFC 9110 `Range`
//! (`206`/`416`), and SPA fallback.

mod r#const;
mod r#fn;
mod r#impl;
mod r#static;
mod r#struct;
mod r#type;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {r#const::*, r#struct::*};

pub(crate) use {r#fn::*, r#static::*, r#type::*};

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8,
};

use std::{
    array::from_fn,
    borrow::Cow,
    collections::{HashMap, VecDeque},
    ffi::OsString,
    fs::{File, Metadata, canonicalize, metadata},
    hash::{BuildHasherDefault, Hasher},
    io::{self, Read},
    mem::MaybeUninit,
    path::{Component, Path, PathBuf},
    pin::Pin,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
    sync::{
        Arc, Mutex, OnceLock, RwLock, RwLockReadGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use {
    hyperlane::{
        ACCEPT_ENCODING, ACCEPT_RANGES, APPLICATION_JAVASCRIPT, APPLICATION_JSON,
        APPLICATION_OCTET_STREAM, APPLICATION_PDF, APPLICATION_WASM, APPLICATION_XML, AUDIO_MPEG,
        CACHE_CONTROL, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, Context, ETAG, FONT_OTF,
        FONT_TTF, FONT_WOFF, FONT_WOFF2, FileExtension, HttpStatus, IF_NONE_MATCH, IMAGE_GIF,
        IMAGE_JPEG, IMAGE_PNG, IMAGE_SVG_XML, IMAGE_WEBP, IMAGE_X_ICON, OK, RANGE, Request,
        RequestHeaders, Response, ResponseError, ResponseHeaders, ServerHook, Status, Stream,
        TEXT_CSS, TEXT_HTML, TEXT_PLAIN, VARY, VIDEO_MP4, VIDEO_WEBM,
        tokio::{
            sync::{Notify, futures::OwnedNotified},
            task::spawn_blocking,
        },
    },
    lombok_macros::*,
};
