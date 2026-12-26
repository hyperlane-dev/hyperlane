/// Precompiled IPv4 CIDR rule storing `(masked_network, bitmask)`.
pub(crate) type Ipv4CidrRule = (u32, u32);

/// Precompiled IPv6 CIDR rule storing `(masked_network, bitmask)`.
pub(crate) type Ipv6CidrRule = (u128, u128);
