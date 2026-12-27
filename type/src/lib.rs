//! http-type
//!
//! A comprehensive Rust type library for HTTP operations and concurrent programming.

mod any;
mod arc_mutex;
mod arc_rwlock;
mod attribute;
mod body;
mod box_leak;
mod box_rwlock;
mod chunked;
mod content_type;
mod cookie;
mod file_extension;
mod hash_map_xx_hash3_64;
mod hash_set_xx_hash3_64;
mod http_status;
mod http_url;
mod http_version;
mod lifetime;
mod methods;
mod panic;
mod protocol;
mod rc_rwlock;
mod request;
mod response;
mod status;
mod stream;
mod task;
mod upgrade_type;
mod websocket_frame;

#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;

pub use {
    any::*, arc_mutex::*, arc_rwlock::*, attribute::*, body::*, box_leak::*, box_rwlock::*,
    content_type::*, cookie::*, file_extension::*, hash_map_xx_hash3_64::*,
    hash_set_xx_hash3_64::*, http_status::*, http_url::*, http_version::*, lifetime::*, methods::*,
    panic::*, protocol::*, rc_rwlock::*, request::*, response::*, status::*, stream::*, task::*,
    upgrade_type::*, websocket_frame::*,
};

pub use {http_compress::*, http_constant::*, serde_json, tokio};

pub(crate) use {
    chunked::fill_chunked_body,
    request::{HTTP_HEADER_TOKEN_TABLE, find_amp_or_eq, find_byte_swar},
    response::DIGITS_200,
};

use std::{
    any::Any,
    borrow::Cow,
    cell::{RefCell, RefMut},
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    error::Error,
    fmt::{self, Debug, Display, Formatter, Write},
    future::{self, Future},
    hash::Hash,
    io::{self, ErrorKind, IoSlice},
    mem::{self, MaybeUninit},
    net::SocketAddr,
    num::ParseIntError,
    pin::{Pin, pin},
    ptr,
    rc::Rc,
    result::Result,
    str::{FromStr, from_utf8, from_utf8_unchecked},
    string::FromUtf8Error,
    sync::{
        self, Arc, OnceLock,
        atomic::{self, AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    thread_local,
    time::Duration,
};

use {
    core::hash::BuildHasherDefault,
    hex::encode,
    lombok_macros::*,
    raw_ptr_cast::{RawAddr, RawCast, StackBuf, VecSpareWriter},
    serde::{Deserialize, Serialize, de::DeserializeOwned},
    serde_json::{from_slice, from_str},
    tokio::{
        io::{
            AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
            ReadBuf,
        },
        net::TcpStream,
        runtime::{Handle, Id},
        select, spawn,
        sync::{
            Mutex, Notify, RwLock, RwLockReadGuard, RwLockWriteGuard,
            mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
            watch::{self, Receiver, Sender},
        },
        task::{JoinError, JoinHandle, LocalSet, spawn_blocking, spawn_local},
        time::{
            Instant, Interval, MissedTickBehavior, Sleep, error::Elapsed, interval, sleep_until,
        },
    },
    url::{ParseError, Url},
};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, uint8x16x4_t, uint32x4_t, vandq_u8, vandq_u32, vceqq_u8, vcgeq_u8, vcleq_u8,
    vcltq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vminvq_u8,
    vmvnq_u8, vorrq_u8, vorrq_u32, vqtbl1q_u8, vqtbl4q_u8, vreinterpret_u64_u8,
    vreinterpretq_u8_u32, vreinterpretq_u16_u8, vreinterpretq_u32_u8, vshlq_n_u32, vshrn_n_u16,
    vshrq_n_u8, vshrq_n_u32, vst1q_u8, vtstq_u8,
};

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8,
    _mm_cmplt_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128, _mm_set_epi32, _mm_set1_epi8,
    _mm_set1_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128, _mm_xor_si128,
};

#[cfg(test)]
use tokio::time::timeout;
