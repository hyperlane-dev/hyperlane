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

pub(crate) use chunked::fill_chunked_body;

use std::{
    any::Any,
    borrow::Cow,
    cell::{RefCell, RefMut},
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    error::Error,
    fmt::{self, Debug, Display, Formatter, Write},
    future::{self, Future},
    hash::Hash,
    io::{self, ErrorKind},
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
    raw_ptr_cast::{
        StackBuf, VecSpareWriter, addr_from_mut, addr_from_ref, extend_lifetime,
        extend_lifetime_mut_from_ref, mut_from_addr, read_unaligned_at, ref_from_addr,
        uninit_slice_assume_init, write_unaligned_at,
    },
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

#[cfg(test)]
use tokio::time::timeout;
