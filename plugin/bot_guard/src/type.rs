use super::*;

/// Pair of frozen HTTP/1.1 full and `HEAD`-only rejection wire buffers.
pub(crate) type FrozenWirePair = (Vec<u8>, Vec<u8>);

/// Compiled exact-path exemption lookup representation (linear small slice + optional hash set).
pub(crate) type CompiledExemptPaths = (Box<[String]>, Option<HashSetXxHash3_64<String>>);
