use super::*;

/// Result alias returned by `hyperlane-plugin-ip-reputation` compilation and initialization APIs.
pub type IpReputationResult<T> = Result<T, IpReputationError>;

/// Internal compiled wire frame pair `(full_wire, head_wire)`.
pub(crate) type FrozenWirePair = (Arc<[u8]>, Arc<[u8]>);

/// Internal prefilter metadata `(mask, min_len, max_len, has_root)` for exact path exclusion.
pub(crate) type ExactFilterMeta = ([u64; 4], usize, usize, bool);

/// Internal prefilter metadata `(mask, min_len, has_root)` for prefix path exclusion.
pub(crate) type PrefixFilterMeta = ([u64; 4], usize, bool);

/// Internal exact-path partition `(small_slice, hash_set_opt)`.
pub(crate) type ExactPathPartition = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Internal resolved client IP pair `(resolved_ip, via_proxy)`.
pub(crate) type ResolvedClientIp = (Option<IpAddr>, bool);

/// Internal borrowed proxy headers tuple `(x_forwarded_for, forwarded, x_real_ip)`.
pub(crate) type ScannedProxyHeaders<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

/// Internal compiled IPv4 threat interval `(start, end, score, flags)`.
pub(crate) type V4ThreatInterval = (u32, u32, u8, u8);

/// Internal compiled IPv4 boolean CIDR sub-bucket slice.
pub(crate) type V4BoolBucket = Box<[(u32, u32)]>;

/// Internal owned immutable string slice alias.
pub(crate) type OwnedPathStr = Box<str>;
