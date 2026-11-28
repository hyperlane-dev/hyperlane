use super::*;

/// `/8` radix table storing sorted exact IPv4 host addresses (`/32`).
pub(crate) type V4ExactBuckets = Box<[Vec<u32>; CIDR_BUCKET_COUNT]>;

/// `/8` radix table storing masked IPv4 network prefixes (`/8`..`/31`).
pub(crate) type V4PrefixBuckets = Box<[Vec<(u32, u32)>; CIDR_BUCKET_COUNT]>;

/// `/8` radix table storing sorted exact IPv6 host addresses (`/128`).
pub(crate) type V6ExactBuckets = Box<[Vec<u128>; CIDR_BUCKET_COUNT]>;

/// `/8` radix table storing masked IPv6 network prefixes (`/8`..`/127`).
pub(crate) type V6PrefixBuckets = Box<[Vec<(u128, u128)>; CIDR_BUCKET_COUNT]>;
