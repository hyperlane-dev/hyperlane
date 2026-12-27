use super::*;

/// Pooled boxed HTTP/3 `Stream` reused across requests without `Arc` or `Mutex`.
pub(crate) type PooledH3Stream = Stream;

/// Outcome of the zero-copy stack-buffered HTTP/3 request head fast path (`None` triggers fallback).
pub(super) type H3FastReadResult =
    Result<Option<Option<(H3DecodedRequestMeta, bool)>>, RequestError>;

/// Outcome of polling a direct HTTP/3 inline request slot.
pub(super) type H3DirectPollOutcome =
    Option<Result<Box<H3ReusableSlot>, (Box<H3ReusableSlot>, Option<PanicData>)>>;

/// Heap-boxed slow-path HTTP/3 task future returning its reusable slot on completion.
pub(super) type H3BoxedTask<'a> = Pin<Box<dyn Future<Output = Box<H3ReusableSlot>> + Send + 'a>>;

/// Unordered queue of slow-path HTTP/3 tasks (streaming bodies, errors, panics, or >16 concurrent streams).
pub(super) type H3SlowTaskQueue<'a> = FuturesUnordered<H3BoxedTask<'a>>;

/// Mutable references to the 16 connection-local inline direct-slot arrays and active bitmask.
pub(super) type H3InlineSlotState<'a, 'b, 'c> = (
    &'b mut [Option<Box<H3ReusableSlot>>; 16],
    &'b mut [Pin<&'c mut Option<InlineRequestFuture<'a>>>; 16],
    &'b mut u16,
);

/// Mutable references to the connection-local slot cache, rolling wire slabs, and slow-task queue.
pub(super) type H3RecycleSlotState<'a, 'b> = (
    &'b mut [Option<Box<H3ReusableSlot>>; H3_CONN_CACHED_SLOTS],
    &'b mut usize,
    &'b mut BytesMut,
    &'b mut BytesMut,
    &'b mut Option<H3SlowTaskQueue<'a>>,
);
