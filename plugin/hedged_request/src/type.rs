use super::*;

/// Compiled 256-bit first-segment-byte prefilter mask, root-match flag, and minimum non-root prefix length.
pub(crate) type PrefixPrefilter = ([u64; 4], bool, usize);

/// Compiled exact-exclusion lookup table (`(linear_small, hash_set, first_byte_mask, len_mask, min_len, max_len)`).
pub(crate) type CompiledExactExclusions = (
    Box<[Box<str>]>,
    Option<HashSetXxHash3_64<String>>,
    [u64; 4],
    u64,
    usize,
    usize,
);

/// Single-pass extracted request hedging signals (`(cache_control, no_hedge, hedge_attempt, idempotency_key)`).
pub(crate) type RequestHedgeSignals<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
);
