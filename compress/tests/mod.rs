mod compress;
mod security;
mod xx_hash3_64;

use super::{
    brotli::{BrotliBufferPool, BrotliPoolPtr, PooledSlice, TypedPoolAlloc},
    *,
};

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use {core::hash::BuildHasherDefault, core::hash::Hasher, twox_hash::xxhash3_64};
