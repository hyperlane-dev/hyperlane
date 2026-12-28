use super::*;

/// 256-bit prefilter mask indexing the first byte after `'/'` for O(1) path rejection.
pub(crate) type ByteBitset256 = [u64; 4];

/// Stack buffer storing formatted decimal `usize` bytes.
pub(crate) type UsizeStackBuf = [MaybeUninit<u8>; USIZE_STACK_CAP];

/// Extracted edge geographic headers from a single request pass (owned region for tests).
#[cfg(test)]
pub(crate) type ExtractedGeoIdentity = (
    Option<[u8; 2]>,
    Option<GeoContinent>,
    Option<u32>,
    Option<String>,
);

/// Zero-allocation extracted edge geographic headers borrowing `region` from request headers.
pub(crate) type ExtractedGeoIdentityRef<'a> = (
    Option<[u8; 2]>,
    Option<GeoContinent>,
    Option<u32>,
    Option<&'a str>,
);

/// Parsed IPv4 or IPv6 inclusive CIDR address range.
pub(crate) type ParsedCidrRange = Result<(u32, u32), (u128, u128)>;

/// Compiled exact path exclusion storage split between small inline slice and `XxHash3_64` set.
pub(crate) type ExactExclusionStorage = (Box<[Box<str>]>, Option<HashSetXxHash3_64<Box<str>>>);

/// Internal synchronous request evaluation result returning either continuation or rejection payload.
pub(crate) type SharedEvalResult = Result<Status, (GeoFenceOutcome, Option<Arc<[u8]>>)>;
