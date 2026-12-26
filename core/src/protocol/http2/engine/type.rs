use super::*;

/// Completed HTTP/2 header block descriptor `(stream_id, end_stream, is_trailer, inline_span)`.
pub(crate) type H2CompletedHeaderBlock = (u32, bool, bool, Option<(usize, usize)>);

/// Outcome of polling a direct HTTP/2 inline request slot.
pub(crate) type H2DirectPollOutcome =
    Option<Result<Box<H2ReusableSlot>, (Box<H2ReusableSlot>, Option<PanicData>)>>;

/// Heap-boxed slow-path HTTP/2 task future returning its reusable slot on completion.
pub(crate) type H2BoxedTask<'a> = Pin<Box<dyn Future<Output = Box<H2ReusableSlot>> + Send + 'a>>;

/// Unordered queue of slow-path HTTP/2 tasks (streaming bodies, errors, panics, or >16 streams).
pub(crate) type H2SlowTaskQueue<'a> = FuturesUnordered<H2BoxedTask<'a>>;

/// Mutable references to the 16 connection-local inline direct-slot arrays and active bitmask.
pub(crate) type H2InlineSlotState<'a, 'b, 'c> = (
    &'b mut [Option<Box<H2ReusableSlot>>; 16],
    &'b mut [Pin<&'c mut Option<InlineRequestFuture<'a>>>; 16],
    &'b mut u16,
);

/// Mutable references to the connection-local slot cache and overflow slow-task queue.
pub(crate) type H2RecycleSlotState<'a, 'b> = (
    &'b mut [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS],
    &'b mut usize,
    &'b mut Option<H2SlowTaskQueue<'a>>,
);
