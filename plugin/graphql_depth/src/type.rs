/// 256-bit first-byte lookup mask for O(1) path and field-weight prefiltering.
pub(crate) type ByteMask256 = [u64; 4];

/// Stack buffer for zero-allocation `u32` decimal header formatting.
pub(crate) type U32StackBuf = [super::MaybeUninit<u8>; super::U32_STACK_BUF_LEN];

/// Pre-frozen HTTP/1.1 full and `HEAD` rejection wire frames indexed by violation variant.
pub(crate) type FrozenWireTable = [Box<[u8]>; super::VIOLATION_VARIANT_COUNT];

/// Byte span and escape flag for an extracted JSON `"query"` string value.
pub(crate) type JsonQuerySpan = (usize, usize, bool);

/// Result of extracting a `"query"` span from one JSON object: `(after_object_offset, optional_span)`.
pub(crate) type JsonObjectQueryResult = (usize, Option<JsonQuerySpan>);
