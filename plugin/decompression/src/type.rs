use super::*;

/// Compiled exact excluded path structures: linear small slice or `XxHash3_64` hash set.
pub(crate) type CompiledExcludePaths = (Box<[String]>, Option<HashSetXxHash3_64<String>>);

/// Stack-allocated decoded `Content-Encoding` chain and active layer count.
pub(crate) type EncodingChain = (
    [Option<DecompressionEncoding>; MAX_ALLOWED_CHAIN_DEPTH],
    usize,
);
