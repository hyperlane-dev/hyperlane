use super::*;

/// 256-bit first-segment byte prefilter mask paired with a root-entry flag.
pub(crate) type PathMaskAndRoot = ([u64; 4], bool);

/// Pair of frozen HTTP/1.1 rejection wire frames `(full_body_wire, head_wire)`.
pub(crate) type FrozenWirePair = (Box<[u8]>, Box<[u8]>);

/// Compiled exact exempt path containers `(linear_small_slice, optional_hash_set)`.
pub(crate) type CompiledExactExempts = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Atomic lifecycle snapshot pairing the effective [`DrainPhase`] with its monotonic epoch.
pub(crate) type PhaseAndEpoch = (DrainPhase, u64);

/// Compiled pre-lowercased bypass header name paired with its constant-time secret token bytes.
pub(crate) type BypassHeaderToken = (Box<str>, Box<[u8]>);
