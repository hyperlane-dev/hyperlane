use super::*;

/// 256-bit prefilter bitset indexed by path byte value (`0..=255`).
pub(crate) type ByteMask256 = [u64; 4];

/// Stack buffer for formatting unsigned decimal header values without heap allocation.
pub(crate) type DecimalStackBuf = [MaybeUninit<u8>; DECIMAL_STACK_CAP];

/// Pair of `(full_wire, head_wire)` pre-frozen HTTP/1.1 rejection frames.
pub(crate) type FrozenWirePair = (Box<[u8]>, Box<[u8]>);

/// Compiled exact path lookup table partitioned into small linear slice or `XxHash3_64` hash set.
pub(crate) type CompiledExactExclusions = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Compiled exact path rule lookup partitioned into small linear slice or `HashMap`.
pub(crate) type CompiledExactRules = (Box<[(Box<str>, usize)]>, Option<HashMap<String, usize>>);
