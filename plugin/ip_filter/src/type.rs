use super::*;

/// 256-bit occupancy bitmap marking `/8` blocks fully covered by compiled CIDRs.
pub(crate) type Slash8Mask = [u64; 4];

/// Compressed sparse row (CSR) offset table indexing 256 `/8` radix buckets.
pub(crate) type Slash8Offsets = Box<[u32; CIDR_OFFSET_LEN]>;
