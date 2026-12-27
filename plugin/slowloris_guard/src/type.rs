use super::*;

/// 256-bit first-segment byte prefilter mask paired with a root-entry flag.
pub(crate) type PathMaskAndRoot = ([u64; 4], bool);

/// Pair of frozen HTTP/1.1 rejection wire frames `(full_body_wire, head_wire)`.
pub(crate) type FrozenWirePair = (Box<[u8]>, Box<[u8]>);

/// Compiled exact excluded path containers `(linear_small_slice, optional_hash_set)`.
pub(crate) type CompiledExactExclusions = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Compiled trusted-proxy IPv4 `(network, mask)` CIDR entry.
pub(crate) type Ipv4Cidr = (u32, u32);

/// Compiled trusted-proxy IPv6 `(network, mask)` CIDR entry.
pub(crate) type Ipv6Cidr = (u128, u128);

/// Parsed trusted-proxy CIDR collections `(ipv4_cidrs, ipv6_cidrs)`.
pub(crate) type CompiledTrustedCidrs = (Box<[Ipv4Cidr]>, Box<[Ipv6Cidr]>);

/// Result of acquiring a per-IP concurrency slot `(acquired, violation, active_count, strikes, banned)`.
pub(crate) type SlotAcquireResult = (bool, SlowlorisViolation, u32, u32, bool);

/// Single-pass extracted request header metrics and optional proxy headers.
pub(crate) type CombinedHeaderScan<'a> = (
    usize,
    usize,
    Option<u64>,
    Option<&'a VecDeque<String>>,
    Option<&'a VecDeque<String>>,
    Option<&'a VecDeque<String>>,
);
