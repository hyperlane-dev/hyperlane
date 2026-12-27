//! http-compress
//!
//! A high-performance async library for HTTP compression/decompression,
//! supporting Brotli, Deflate, and Gzip algorithms. Provides both compression
//! and decompression capabilities with optimized memory usage,
//! ideal for HTTP clients/servers and network programming.

mod brotli;
mod compress;
mod deflate;
mod gzip;
mod xx_hash3_64;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {compress::Compress, xx_hash3_64::*};

pub(crate) use compress::{
    BROTLI_DEFAULT_QUALITY, BROTLI_DEFAULT_WINDOW_BITS, MAX_DECOMPRESSED_BYTES,
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
    vreinterpretq_u16_u8, vshrn_n_u16,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
};

use std::{
    borrow::Cow,
    cell::{RefCell, RefMut},
    collections::HashMap,
    fmt,
    mem::{MaybeUninit, size_of},
    ptr, slice,
    str::FromStr,
    thread_local,
};

use {
    ::brotli::{
        Allocator, BrotliDecompressStream, BrotliResult, BrotliState, HuffmanCode, SliceWrapper,
        SliceWrapperMut,
        enc::{
            BrotliAlloc, PDF, StaticCommand, ZopfliNode,
            cluster::HistogramPair,
            command::Command,
            encode::{
                BrotliEncoderDestroyInstance, BrotliEncoderOperation, BrotliEncoderParameter,
                BrotliEncoderStateStruct,
            },
            entropy_encode::HuffmanTree,
            floatX,
            histogram::{ContextType, HistogramCommand, HistogramDistance, HistogramLiteral},
            interface::PredictionModeContextMap,
            s16, v8,
        },
        {InputPair, InputReferenceMut},
    },
    core::hash::{BuildHasherDefault, Hasher},
    flate2::{self, Compression, Decompress, FlushCompress, FlushDecompress, Status},
    raw_ptr_cast::{RawCast, RawPtr},
    twox_hash::xxhash3_64::{self, DEFAULT_SECRET_LENGTH, RawHasher, SecretBuffer},
};
