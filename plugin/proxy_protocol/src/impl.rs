use super::*;

/// Implements [`Display`] for [`ProxySource`].
impl Display for ProxySource {
    /// Formats the attribution source label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::Peer => LABEL_SOURCE_PEER,
            Self::ProxyProtocolV1 => LABEL_SOURCE_V1,
            Self::ProxyProtocolV2 => LABEL_SOURCE_V2,
            Self::Forwarded => LABEL_SOURCE_FORWARDED,
            Self::XForwardedFor => LABEL_SOURCE_XFF,
            Self::XRealIp => LABEL_SOURCE_X_REAL_IP,
        };
        f.write_str(label)
    }
}

/// Implements [`Display`] for [`ProxyProtocolError`].
impl Display for ProxyProtocolError {
    /// Formats this error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str(ERR_INCOMPLETE),
            Self::InvalidSignature => f.write_str(ERR_INVALID_SIGNATURE),
            Self::InvalidVersion => f.write_str(ERR_INVALID_VERSION),
            Self::InvalidCommand => f.write_str(ERR_INVALID_COMMAND),
            Self::InvalidAddressFamily => f.write_str(ERR_INVALID_FAMILY),
            Self::InvalidAddress => f.write_str(ERR_INVALID_ADDRESS),
            Self::InvalidPort => f.write_str(ERR_INVALID_PORT),
            Self::InvalidLength => f.write_str(ERR_INVALID_LENGTH),
            Self::InvalidTlv => f.write_str(ERR_INVALID_TLV),
            Self::Crc32cMismatch => f.write_str(ERR_CRC32C_MISMATCH),
            Self::LineTooLong => f.write_str(ERR_LINE_TOO_LONG),
            Self::InvalidCidr(spec) => {
                f.write_str(ERR_INVALID_CIDR_PREFIX)?;
                f.write_str(spec)
            }
        }
    }
}

/// Implements [`Error`] for [`ProxyProtocolError`].
impl Error for ProxyProtocolError {}

/// Inherent parsing and CRC32C helpers on [`ProxyProtocolParser`].
impl ProxyProtocolParser {
    /// Computes the Castagnoli CRC32C checksum over `data`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    ///
    /// # Returns
    ///
    /// - `u32` - Castagnoli CRC32C checksum.
    #[inline]
    pub fn crc32c(data: &[u8]) -> u32 {
        compute_crc32c(data)
    }

    /// Parses an HAProxy PROXY Protocol v1 ASCII header without heap allocations on valid addresses.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input buffer starting at the PROXY v1 line.
    ///
    /// # Returns
    ///
    /// - `Result<(ProxyHeader, usize), ProxyProtocolError>` - Parsed header and consumed byte count.
    pub fn parse_v1(input: &[u8]) -> Result<(ProxyHeader, usize), ProxyProtocolError> {
        if input.len() < PROXY_V1_PREFIX.len() {
            if PROXY_V1_PREFIX.starts_with(input) {
                return Err(ProxyProtocolError::Incomplete);
            }
            return Err(ProxyProtocolError::InvalidSignature);
        }
        if &input[..PROXY_V1_PREFIX.len()] != PROXY_V1_PREFIX {
            return Err(ProxyProtocolError::InvalidSignature);
        }
        let scan_limit: usize = input.len().min(PROXY_V1_MAX_LEN);
        let lf_pos: usize = match find_byte_simd(&input[..scan_limit], b'\n') {
            Some(pos) => pos,
            None => {
                if input.len() >= PROXY_V1_MAX_LEN {
                    return Err(ProxyProtocolError::LineTooLong);
                }
                return Err(ProxyProtocolError::Incomplete);
            }
        };
        if lf_pos < PROXY_V1_PREFIX.len() + 1 || input[lf_pos - 1] != b'\r' {
            return Err(ProxyProtocolError::InvalidSignature);
        }
        let consumed: usize = lf_pos + 1;
        let body: &[u8] = &input[PROXY_V1_PREFIX.len()..lf_pos - 1];
        if body == PROXY_V1_UNKNOWN
            || (body.len() > PROXY_V1_UNKNOWN.len()
                && &body[..PROXY_V1_UNKNOWN.len()] == PROXY_V1_UNKNOWN
                && body[PROXY_V1_UNKNOWN.len()] == b' ')
        {
            return Ok((
                ProxyHeader {
                    version: ProxyVersion::V1,
                    command: ProxyCommand::Proxy,
                    family: ProxyAddressFamily::Unspec,
                    transport: ProxyTransport::Unspec,
                    source_ip: None,
                    destination_ip: None,
                    source_port: None,
                    destination_port: None,
                    unix_source: None,
                    unix_destination: None,
                    alpn: None,
                    authority: None,
                    netns: None,
                    ssl: None,
                    crc32c_verified: false,
                    tlvs: Vec::new(),
                },
                consumed,
            ));
        }
        if body.len() > 5 && &body[..4] == PROXY_V1_TCP4 && body[4] == b' ' {
            let blen: usize = body.len();
            let mut pos: usize = 5;
            let src: Ipv4Addr = match parse_ipv4_at(body, &mut pos) {
                Some(ip) => ip,
                None => {
                    if find_byte_simd(&body[5..], b' ').is_none() {
                        return Err(ProxyProtocolError::InvalidLength);
                    }
                    return Err(ProxyProtocolError::InvalidAddress);
                }
            };
            if pos >= blen || body[pos] != b' ' {
                return Err(if pos >= blen {
                    ProxyProtocolError::InvalidLength
                } else {
                    ProxyProtocolError::InvalidAddress
                });
            }
            pos += 1;
            let dst_start: usize = pos;
            let dst: Ipv4Addr = match parse_ipv4_at(body, &mut pos) {
                Some(ip) => ip,
                None => {
                    if find_byte_simd(&body[dst_start..], b' ').is_none() {
                        return Err(ProxyProtocolError::InvalidLength);
                    }
                    return Err(ProxyProtocolError::InvalidAddress);
                }
            };
            if pos >= blen || body[pos] != b' ' {
                return Err(if pos >= blen {
                    ProxyProtocolError::InvalidLength
                } else {
                    ProxyProtocolError::InvalidAddress
                });
            }
            pos += 1;
            let src_port_start: usize = pos;
            let src_port: u16 = match parse_strict_port_at(body, &mut pos) {
                Ok(p) => p,
                Err(err) => {
                    if find_byte_simd(&body[src_port_start..], b' ').is_none() {
                        return Err(ProxyProtocolError::InvalidLength);
                    }
                    return Err(err);
                }
            };
            if pos >= blen {
                return Err(ProxyProtocolError::InvalidLength);
            }
            let dst_port_slice: &[u8] = &body[pos + 1..];
            if find_byte_simd(dst_port_slice, b' ').is_some() {
                return Err(ProxyProtocolError::InvalidLength);
            }
            let dst_port: u16 = parse_strict_port(dst_port_slice)?;
            return Ok((
                ProxyHeader {
                    version: ProxyVersion::V1,
                    command: ProxyCommand::Proxy,
                    family: ProxyAddressFamily::Inet,
                    transport: ProxyTransport::Stream,
                    source_ip: Some(IpAddr::V4(src)),
                    destination_ip: Some(IpAddr::V4(dst)),
                    source_port: Some(src_port),
                    destination_port: Some(dst_port),
                    unix_source: None,
                    unix_destination: None,
                    alpn: None,
                    authority: None,
                    netns: None,
                    ssl: None,
                    crc32c_verified: false,
                    tlvs: Vec::new(),
                },
                consumed,
            ));
        }
        let mut parts: [&[u8]; 5] = [&[]; 5];
        let mut part_count: usize = 0;
        let mut start: usize = 0;
        for (idx, &b) in body.iter().enumerate() {
            if b == b' ' {
                if part_count >= 5 {
                    return Err(ProxyProtocolError::InvalidLength);
                }
                parts[part_count] = &body[start..idx];
                part_count += 1;
                start = idx + 1;
            }
        }
        if part_count != 4 {
            return Err(ProxyProtocolError::InvalidLength);
        }
        parts[4] = &body[start..];
        let (family, src_ip, dst_ip): (ProxyAddressFamily, IpAddr, IpAddr) = match parts[0] {
            PROXY_V1_TCP6 => {
                let src: Ipv6Addr = from_utf8(parts[1])
                    .ok()
                    .and_then(|s: &str| s.parse::<Ipv6Addr>().ok())
                    .ok_or(ProxyProtocolError::InvalidAddress)?;
                let dst: Ipv6Addr = from_utf8(parts[2])
                    .ok()
                    .and_then(|s: &str| s.parse::<Ipv6Addr>().ok())
                    .ok_or(ProxyProtocolError::InvalidAddress)?;
                (ProxyAddressFamily::Inet6, IpAddr::V6(src), IpAddr::V6(dst))
            }
            _ => return Err(ProxyProtocolError::InvalidAddressFamily),
        };
        let src_port: u16 = parse_strict_port(parts[3])?;
        let dst_port: u16 = parse_strict_port(parts[4])?;
        Ok((
            ProxyHeader {
                version: ProxyVersion::V1,
                command: ProxyCommand::Proxy,
                family,
                transport: ProxyTransport::Stream,
                source_ip: Some(src_ip),
                destination_ip: Some(dst_ip),
                source_port: Some(src_port),
                destination_port: Some(dst_port),
                unix_source: None,
                unix_destination: None,
                alpn: None,
                authority: None,
                netns: None,
                ssl: None,
                crc32c_verified: false,
                tlvs: Vec::new(),
            },
            consumed,
        ))
    }

    /// Parses an HAProxy PROXY Protocol v2 binary header including TLV extensions and optional CRC32C validation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input buffer starting at the 12-byte PROXY v2 signature.
    /// - `bool` - Whether to enforce `PP2_TYPE_CRC32C` verification when present.
    ///
    /// # Returns
    ///
    /// - `Result<(ProxyHeader, usize), ProxyProtocolError>` - Parsed header and consumed byte count.
    pub fn parse_v2(
        input: &[u8],
        verify_crc32c: bool,
    ) -> Result<(ProxyHeader, usize), ProxyProtocolError> {
        if input.len() < PROXY_V2_SIGNATURE.len() {
            if PROXY_V2_SIGNATURE.starts_with(input) {
                return Err(ProxyProtocolError::Incomplete);
            }
            return Err(ProxyProtocolError::InvalidSignature);
        }
        if input[..PROXY_V2_SIGNATURE.len()] != PROXY_V2_SIGNATURE {
            return Err(ProxyProtocolError::InvalidSignature);
        }
        if input.len() < PROXY_V2_HEADER_LEN {
            return Err(ProxyProtocolError::Incomplete);
        }
        let ver_cmd: u8 = input[12];
        if (ver_cmd & PROXY_V2_VERSION_MASK) != PROXY_V2_VERSION_BITS {
            return Err(ProxyProtocolError::InvalidVersion);
        }
        let command: ProxyCommand = match ver_cmd & PROXY_V2_COMMAND_MASK {
            0x00 => ProxyCommand::Local,
            0x01 => ProxyCommand::Proxy,
            _ => return Err(ProxyProtocolError::InvalidCommand),
        };
        let fam_proto: u8 = input[13];
        let family: ProxyAddressFamily = match fam_proto >> 4 {
            0x00 => ProxyAddressFamily::Unspec,
            0x01 => ProxyAddressFamily::Inet,
            0x02 => ProxyAddressFamily::Inet6,
            0x03 => ProxyAddressFamily::Unix,
            _ => return Err(ProxyProtocolError::InvalidAddressFamily),
        };
        let transport: ProxyTransport = match fam_proto & 0x0F {
            0x00 => ProxyTransport::Unspec,
            0x01 => ProxyTransport::Stream,
            0x02 => ProxyTransport::Dgram,
            _ => return Err(ProxyProtocolError::InvalidAddressFamily),
        };
        let payload_len: usize = usize::from(u16::from_be_bytes([input[14], input[15]]));
        let total_len: usize = PROXY_V2_HEADER_LEN + payload_len;
        if input.len() < total_len {
            return Err(ProxyProtocolError::Incomplete);
        }
        let payload: &[u8] = &input[PROXY_V2_HEADER_LEN..total_len];
        let mut source_ip: Option<IpAddr> = None;
        let mut destination_ip: Option<IpAddr> = None;
        let mut source_port: Option<u16> = None;
        let mut destination_port: Option<u16> = None;
        let mut unix_source: Option<String> = None;
        let mut unix_destination: Option<String> = None;
        let addr_len: usize = match family {
            ProxyAddressFamily::Unspec => 0,
            ProxyAddressFamily::Inet => {
                if payload_len < PROXY_V2_IPV4_ADDR_LEN {
                    return Err(ProxyProtocolError::InvalidLength);
                }
                source_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    payload[0], payload[1], payload[2], payload[3],
                )));
                destination_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    payload[4], payload[5], payload[6], payload[7],
                )));
                source_port = Some(u16::from_be_bytes([payload[8], payload[9]]));
                destination_port = Some(u16::from_be_bytes([payload[10], payload[11]]));
                PROXY_V2_IPV4_ADDR_LEN
            }
            ProxyAddressFamily::Inet6 => {
                if payload_len < PROXY_V2_IPV6_ADDR_LEN {
                    return Err(ProxyProtocolError::InvalidLength);
                }
                let src_bits: u128 = u128::from_be_bytes([
                    payload[0],
                    payload[1],
                    payload[2],
                    payload[3],
                    payload[4],
                    payload[5],
                    payload[6],
                    payload[7],
                    payload[8],
                    payload[9],
                    payload[10],
                    payload[11],
                    payload[12],
                    payload[13],
                    payload[14],
                    payload[15],
                ]);
                let dst_bits: u128 = u128::from_be_bytes([
                    payload[16],
                    payload[17],
                    payload[18],
                    payload[19],
                    payload[20],
                    payload[21],
                    payload[22],
                    payload[23],
                    payload[24],
                    payload[25],
                    payload[26],
                    payload[27],
                    payload[28],
                    payload[29],
                    payload[30],
                    payload[31],
                ]);
                source_ip = Some(IpAddr::V6(Ipv6Addr::from(src_bits)));
                destination_ip = Some(IpAddr::V6(Ipv6Addr::from(dst_bits)));
                source_port = Some(u16::from_be_bytes([payload[32], payload[33]]));
                destination_port = Some(u16::from_be_bytes([payload[34], payload[35]]));
                PROXY_V2_IPV6_ADDR_LEN
            }
            ProxyAddressFamily::Unix => {
                if payload_len < PROXY_V2_UNIX_ADDR_LEN {
                    return Err(ProxyProtocolError::InvalidLength);
                }
                unix_source = parse_unix_path_slot(&payload[..PROXY_V2_UNIX_PATH_LEN]);
                unix_destination =
                    parse_unix_path_slot(&payload[PROXY_V2_UNIX_PATH_LEN..PROXY_V2_UNIX_ADDR_LEN]);
                PROXY_V2_UNIX_ADDR_LEN
            }
        };
        if addr_len == payload_len {
            return Ok((
                ProxyHeader {
                    version: ProxyVersion::V2,
                    command,
                    family,
                    transport,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    unix_source,
                    unix_destination,
                    alpn: None,
                    authority: None,
                    netns: None,
                    ssl: None,
                    crc32c_verified: false,
                    tlvs: Vec::new(),
                },
                total_len,
            ));
        }
        let mut alpn: Option<Vec<u8>> = None;
        let mut authority: Option<String> = None;
        let mut netns: Option<String> = None;
        let mut ssl: Option<ProxySslInfo> = None;
        let mut crc_slot: Option<(usize, u32)> = None;
        let mut tlvs: Vec<ProxyTlv> = Vec::new();
        let mut tlv_pos: usize = addr_len;
        while tlv_pos < payload_len {
            if payload_len - tlv_pos < 3 {
                return Err(ProxyProtocolError::InvalidTlv);
            }
            let kind: u8 = payload[tlv_pos];
            let val_len: usize = usize::from(u16::from_be_bytes([
                payload[tlv_pos + 1],
                payload[tlv_pos + 2],
            ]));
            let val_start: usize = tlv_pos + 3;
            let val_end: usize = val_start + val_len;
            if val_end > payload_len {
                return Err(ProxyProtocolError::InvalidTlv);
            }
            let val: &[u8] = &payload[val_start..val_end];
            match kind {
                PP2_TYPE_ALPN => {
                    alpn = Some(val.to_vec());
                }
                PP2_TYPE_AUTHORITY => {
                    authority = from_utf8(val).ok().map(str::to_owned);
                }
                PP2_TYPE_NETNS => {
                    netns = from_utf8(val).ok().map(str::to_owned);
                }
                PP2_TYPE_CRC32C => {
                    if val_len != 4 {
                        return Err(ProxyProtocolError::InvalidTlv);
                    }
                    let expected: u32 = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    crc_slot = Some((PROXY_V2_HEADER_LEN + val_start, expected));
                }
                PP2_TYPE_SSL => {
                    ssl = Some(parse_ssl_tlv(val)?);
                }
                _ => {}
            }
            tlvs.push(ProxyTlv {
                kind,
                value: val.to_vec(),
            });
            tlv_pos = val_end;
        }
        let mut crc32c_verified: bool = false;
        if verify_crc32c && let Some((crc_offset, expected_crc)) = crc_slot {
            let computed: u32 = compute_v2_frame_crc32c(&input[..total_len], crc_offset);
            if computed != expected_crc {
                return Err(ProxyProtocolError::Crc32cMismatch);
            }
            crc32c_verified = true;
        }
        Ok((
            ProxyHeader {
                version: ProxyVersion::V2,
                command,
                family,
                transport,
                source_ip,
                destination_ip,
                source_port,
                destination_port,
                unix_source,
                unix_destination,
                alpn,
                authority,
                netns,
                ssl,
                crc32c_verified,
                tlvs,
            },
            total_len,
        ))
    }

    /// Auto-detects and parses either PROXY Protocol v2 (binary) or v1 (ASCII) from `input`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input buffer.
    /// - `bool` - Whether to enforce `PP2_TYPE_CRC32C` verification on v2 headers.
    ///
    /// # Returns
    ///
    /// - `Result<(ProxyHeader, usize), ProxyProtocolError>` - Parsed header and consumed byte count.
    #[inline]
    pub fn parse(
        input: &[u8],
        verify_crc32c: bool,
    ) -> Result<(ProxyHeader, usize), ProxyProtocolError> {
        let Some(&first) = input.first() else {
            return Err(ProxyProtocolError::Incomplete);
        };
        if first == PROXY_V2_SIGNATURE[0] {
            Self::parse_v2(input, verify_crc32c)
        } else if first == PROXY_V1_PREFIX[0] {
            Self::parse_v1(input)
        } else {
            Err(ProxyProtocolError::InvalidSignature)
        }
    }
}

/// Inherent CIDR parsing and matching methods on [`ProxyCidrNet`].
impl ProxyCidrNet {
    /// Returns the CIDR prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    ///
    /// # Returns
    ///
    /// - `u8` - Prefix length in bits.
    #[inline(always)]
    pub fn get_prefix_len(&self) -> u8 {
        let Self { prefix_len, .. } = self;
        *prefix_len
    }

    /// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Raw IP address.
    ///
    /// # Returns
    ///
    /// - `IpAddr` - Canonical IP address.
    #[inline(always)]
    pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            IpAddr::V4(v4) => IpAddr::V4(v4),
        }
    }

    /// Parses a CIDR string or bare IP address into [`ProxyCidrNet`].
    ///
    /// # Arguments
    ///
    /// - `&str` - CIDR (for example `"10.0.0.0/8"`) or bare IP string (for example `"::1"`).
    ///
    /// # Returns
    ///
    /// - `Result<Self, ProxyProtocolError>` - Parsed network or [`ProxyProtocolError::InvalidCidr`].
    pub fn parse(spec: &str) -> Result<Self, ProxyProtocolError> {
        let trimmed: &str = spec.trim();
        let (addr_str, prefix_opt): (&str, Option<&str>) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str
            .parse::<IpAddr>()
            .map_err(|_| ProxyProtocolError::InvalidCidr(spec.to_owned()))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len: u8 = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|bits: &u8| *bits <= 32)
                        .ok_or_else(|| ProxyProtocolError::InvalidCidr(spec.to_owned()))?,
                    None => 32,
                };
                let mask: u32 = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - u32::from(prefix_len))
                };
                let net: u32 = u32::from(v4) & mask;
                Ok(Self {
                    is_v4: true,
                    v4_net: net,
                    v4_mask: mask,
                    v6_net: 0,
                    v6_mask: 0,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len: u8 = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|bits: &u8| *bits <= 128)
                        .ok_or_else(|| ProxyProtocolError::InvalidCidr(spec.to_owned()))?,
                    None => 128,
                };
                if prefix_len >= 96
                    && let Some(v4) = v6.to_ipv4_mapped()
                {
                    let v4_prefix: u8 = prefix_len - 96;
                    let mask: u32 = if v4_prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - u32::from(v4_prefix))
                    };
                    let net: u32 = u32::from(v4) & mask;
                    return Ok(Self {
                        is_v4: true,
                        v4_net: net,
                        v4_mask: mask,
                        v6_net: 0,
                        v6_mask: 0,
                        prefix_len: v4_prefix,
                    });
                }
                let mask: u128 = if prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - u32::from(prefix_len))
                };
                let net: u128 = u128::from(v6) & mask;
                Ok(Self {
                    is_v4: false,
                    v4_net: 0,
                    v4_mask: 0,
                    v6_net: net,
                    v6_mask: mask,
                    prefix_len,
                })
            }
        }
    }

    /// Reports whether canonicalized `ip` belongs to this CIDR prefix.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline(always)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let Self {
            is_v4,
            v4_net,
            v4_mask,
            v6_net,
            v6_mask,
            ..
        } = self;
        match Self::canonicalize_ip(ip) {
            IpAddr::V4(v4) => *is_v4 && (u32::from(v4) & *v4_mask) == *v4_net,
            IpAddr::V6(v6) => !*is_v4 && (u128::from(v6) & *v6_mask) == *v6_net,
        }
    }
}

/// Inherent compilation and lookup methods on [`ProxyCidrTable`].
impl ProxyCidrTable {
    /// Compiles a slice of [`ProxyCidrNet`] into a cache-resident IPv4/IPv6 prefix-mask table.
    ///
    /// # Arguments
    ///
    /// - `&[ProxyCidrNet]` - Networks to include.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled prefix-mask table.
    pub fn from_nets(nets: &[ProxyCidrNet]) -> Self {
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        for net in nets {
            if net.is_v4 {
                v4.push((net.v4_net, net.v4_mask));
            } else {
                v6.push((net.v6_net, net.v6_mask));
            }
        }
        Self {
            v4: v4.into_boxed_slice(),
            v6: v6.into_boxed_slice(),
        }
    }

    /// Reports whether already-canonicalized `ip` matches any compiled prefix in this table.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Already-canonicalized IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline(always)]
    pub(crate) fn contains_canonical(&self, ip: IpAddr) -> bool {
        let Self { v4, v6 } = self;
        match ip {
            IpAddr::V4(addr) => {
                let bits: u32 = u32::from(addr);
                let len: usize = v4.len();
                let mut i: usize = 0;
                while i + 4 <= len {
                    if ((bits & v4[i].1) == v4[i].0)
                        | ((bits & v4[i + 1].1) == v4[i + 1].0)
                        | ((bits & v4[i + 2].1) == v4[i + 2].0)
                        | ((bits & v4[i + 3].1) == v4[i + 3].0)
                    {
                        return true;
                    }
                    i += 4;
                }
                while i < len {
                    if (bits & v4[i].1) == v4[i].0 {
                        return true;
                    }
                    i += 1;
                }
                false
            }
            IpAddr::V6(addr) => {
                let bits: u128 = u128::from(addr);
                v6.iter()
                    .any(|&(net, mask): &(u128, u128)| (bits & mask) == net)
            }
        }
    }

    /// Reports whether canonicalized `ip` matches any compiled prefix in this table.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline(always)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.contains_canonical(ProxyCidrNet::canonicalize_ip(ip))
    }

    /// Reports whether this table contains zero networks.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        let Self { v4, v6 } = self;
        v4.is_empty() && v6.is_empty()
    }

    /// Returns the total number of compiled IPv4 and IPv6 prefixes.
    ///
    /// # Returns
    ///
    /// - `usize` - Total prefix count.
    #[inline(always)]
    pub fn len(&self) -> usize {
        let Self { v4, v6 } = self;
        v4.len() + v6.len()
    }
}

/// Implements [`Default`] for [`ProxyProtocolConfig`].
impl Default for ProxyProtocolConfig {
    /// Returns production-safe defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            max_trusted_hops: DEFAULT_MAX_TRUSTED_HOPS,
            trust_forwarded: true,
            trust_x_forwarded_for: true,
            trust_x_real_ip: true,
            proxy_header_name: None,
            strict_malformed: false,
            strict_untrusted: false,
            verify_crc32c: true,
            reject_malformed_status: HttpStatus::BadRequest,
            reject_untrusted_status: HttpStatus::Forbidden,
            reject_content_type: DEFAULT_PROXY_REJECT_CONTENT_TYPE.to_owned(),
            reject_malformed_body: DEFAULT_PROXY_MALFORMED_BODY.to_vec(),
            reject_untrusted_body: DEFAULT_PROXY_UNTRUSTED_BODY.to_vec(),
        }
    }
}

/// Inherent fluent builders for [`ProxyProtocolConfig`].
impl ProxyProtocolConfig {
    /// Appends trusted proxy CIDR specifications.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of CIDR or IP strings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ProxyProtocolError>` - Updated config or CIDR error.
    pub fn with_trusted_proxies<I, S>(mut self, cidrs: I) -> Result<Self, ProxyProtocolError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in cidrs {
            self.get_mut_trusted_proxies()
                .push(ProxyCidrNet::parse(spec.as_ref())?);
        }
        Ok(self)
    }

    /// Sets maximum right-to-left trusted proxy hops (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum hop count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_trusted_hops(mut self, max_hops: usize) -> Self {
        self.set_max_trusted_hops(max_hops.max(1));
        self
    }

    /// Enables or disables RFC 7239 `Forwarded` header attribution.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to trust `Forwarded`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_forwarded(mut self, enabled: bool) -> Self {
        self.set_trust_forwarded(enabled);
        self
    }

    /// Enables or disables `X-Forwarded-For` attribution.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to trust `X-Forwarded-For`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_x_forwarded_for(mut self, enabled: bool) -> Self {
        self.set_trust_x_forwarded_for(enabled);
        self
    }

    /// Enables or disables `X-Real-IP` fallback attribution.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to trust `X-Real-IP`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_x_real_ip(mut self, enabled: bool) -> Self {
        self.set_trust_x_real_ip(enabled);
        self
    }

    /// Sets an optional request header carrying a raw PROXY v1 line or hex-encoded PROXY v2 frame.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_proxy_header_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_proxy_header_name(Some(name.into()));
        self
    }

    /// Enables or disables strict rejection on malformed PROXY headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether malformed headers return an error response.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strict_malformed(mut self, strict: bool) -> Self {
        self.set_strict_malformed(strict);
        self
    }

    /// Enables or disables strict rejection on proxy headers from untrusted peers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether untrusted proxy headers return an error response.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strict_untrusted(mut self, strict: bool) -> Self {
        self.set_strict_untrusted(strict);
        self
    }

    /// Enables or disables `PP2_TYPE_CRC32C` verification.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether CRC32C checksums are enforced.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_verify_crc32c(mut self, verify: bool) -> Self {
        self.set_verify_crc32c(verify);
        self
    }
}

/// Default construction for [`ProxyProtocolMetrics`].
impl Default for ProxyProtocolMetrics {
    /// Allocates 32 zeroed cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded telemetry container.
    fn default() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| ProxyProtocolMetricStripe::default())),
        }
    }
}

/// Inherent compilation, attribution, rejection, and telemetry methods for [`ProxyProtocolEngine`].
impl ProxyProtocolEngine {
    /// Compiles `config` into a ready-to-serve [`ProxyProtocolEngine`].
    ///
    /// # Arguments
    ///
    /// - `ProxyProtocolConfig` - Engine configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-allocation engine.
    pub fn new(config: ProxyProtocolConfig) -> Self {
        let trusted_table: ProxyCidrTable = ProxyCidrTable::from_nets(config.get_trusted_proxies());
        let proxy_header_lower: Option<String> = config
            .try_get_proxy_header_name()
            .as_ref()
            .map(|name: &String| name.trim().to_ascii_lowercase())
            .filter(|name: &String| !name.is_empty());
        let prebuilt_malformed_wire: Arc<[u8]> = build_reject_wire(
            config.get_reject_malformed_status(),
            config.get_reject_content_type(),
            config.get_reject_malformed_body(),
        );
        let prebuilt_untrusted_wire: Arc<[u8]> = build_reject_wire(
            config.get_reject_untrusted_status(),
            config.get_reject_content_type(),
            config.get_reject_untrusted_body(),
        );
        Self {
            config,
            trusted_table,
            proxy_header_lower,
            prebuilt_malformed_wire,
            prebuilt_untrusted_wire,
            metrics: ProxyProtocolMetrics::default(),
        }
    }

    /// Returns the retained configuration.
    ///
    /// # Returns
    ///
    /// - `&ProxyProtocolConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &ProxyProtocolConfig {
        let Self { config, .. } = self;
        config
    }

    /// Captures a point-in-time snapshot of all atomic telemetry counters.
    ///
    /// # Returns
    ///
    /// - `ProxyProtocolMetricsSnapshot` - Telemetry snapshot.
    #[inline]
    pub fn metrics(&self) -> ProxyProtocolMetricsSnapshot {
        let Self { metrics, .. } = self;
        let mut v1_parsed: u64 = 0;
        let mut v2_parsed: u64 = 0;
        let mut forwarded_resolved: u64 = 0;
        let mut untrusted_ignored: u64 = 0;
        let mut rejected_malformed: u64 = 0;
        for stripe in metrics.stripes.iter() {
            v1_parsed += stripe.v1_parsed.load(Ordering::Relaxed);
            v2_parsed += stripe.v2_parsed.load(Ordering::Relaxed);
            forwarded_resolved += stripe.forwarded_resolved.load(Ordering::Relaxed);
            untrusted_ignored += stripe.untrusted_ignored.load(Ordering::Relaxed);
            rejected_malformed += stripe.rejected_malformed.load(Ordering::Relaxed);
        }
        ProxyProtocolMetricsSnapshot {
            v1_parsed,
            v2_parsed,
            forwarded_resolved,
            untrusted_ignored,
            rejected_malformed,
        }
    }

    /// Parses a raw PROXY Protocol v1 or v2 frame, recording telemetry counters.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw PROXY header bytes.
    ///
    /// # Returns
    ///
    /// - `Result<(ProxyHeader, usize), ProxyProtocolError>` - Decoded header and consumed length.
    pub fn parse_raw_header(
        &self,
        bytes: &[u8],
    ) -> Result<(ProxyHeader, usize), ProxyProtocolError> {
        let Self {
            config, metrics, ..
        } = self;
        let stripe: &ProxyProtocolMetricStripe = &metrics.stripes[current_proxy_protocol_stripe()];
        match ProxyProtocolParser::parse(bytes, config.get_verify_crc32c()) {
            Ok((header, consumed)) => {
                match header.get_version() {
                    ProxyVersion::V1 => {
                        let _: u64 = stripe.v1_parsed.fetch_add(1, Ordering::Relaxed);
                    }
                    ProxyVersion::V2 => {
                        let _: u64 = stripe.v2_parsed.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok((header, consumed))
            }
            Err(err) => {
                let _: u64 = stripe.rejected_malformed.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    /// Resolves client attribution via right-to-left peeling over pre-scanned RFC 7239 `Forwarded` values.
    ///
    /// # Arguments
    ///
    /// - `&VecDeque<String>` - Pre-scanned `Forwarded` header values.
    /// - `IpAddr` - Canonical trusted transport peer IP.
    ///
    /// # Returns
    ///
    /// - `Option<ProxyClientInfo>` - Attributed client info when a valid `for=` hop is found.
    fn resolve_forwarded_vals(
        &self,
        values: &VecDeque<String>,
        peer_ip: IpAddr,
    ) -> Option<ProxyClientInfo> {
        let Self {
            config,
            trusted_table,
            ..
        } = self;
        let max_hops: usize = config.get_max_trusted_hops();
        let mut hops: usize = 0;
        let mut candidate: Option<ForwardedElement<'_>> = None;
        for raw_val in values.iter().rev() {
            for elem in raw_val.rsplit(',') {
                let Some(parsed) = parse_forwarded_element(elem) else {
                    continue;
                };
                hops += 1;
                candidate = Some(parsed);
                if !trusted_table.contains_canonical(parsed.0) || hops >= max_hops {
                    let (ip, port, proto, host): ForwardedElement<'_> = parsed;
                    return Some(ProxyClientInfo {
                        client_ip: ip,
                        client_port: port,
                        peer_ip: Some(peer_ip),
                        scheme: proto.map(str::to_owned),
                        authority: host.map(str::to_owned),
                        source: ProxySource::Forwarded,
                        verified_by_trusted_proxy: true,
                    });
                }
            }
        }
        candidate.map(
            |(ip, port, proto, host): ForwardedElement<'_>| ProxyClientInfo {
                client_ip: ip,
                client_port: port,
                peer_ip: Some(peer_ip),
                scheme: proto.map(str::to_owned),
                authority: host.map(str::to_owned),
                source: ProxySource::Forwarded,
                verified_by_trusted_proxy: true,
            },
        )
    }

    /// Resolves client attribution via right-to-left peeling over pre-scanned `X-Forwarded-For` values.
    ///
    /// # Arguments
    ///
    /// - `&VecDeque<String>` - Pre-scanned `X-Forwarded-For` header values.
    /// - `&ScannedProxyHeaders<'_>` - Pre-scanned proxy metadata headers.
    /// - `IpAddr` - Canonical trusted transport peer IP.
    ///
    /// # Returns
    ///
    /// - `Option<ProxyClientInfo>` - Attributed client info when a valid IP entry is found.
    fn resolve_xff_vals(
        &self,
        values: &VecDeque<String>,
        scanned: &ScannedProxyHeaders<'_>,
        peer_ip: IpAddr,
    ) -> Option<ProxyClientInfo> {
        let Self {
            config,
            trusted_table,
            ..
        } = self;
        let max_hops: usize = config.get_max_trusted_hops();
        let mut hops: usize = 0;
        let mut candidate: Option<(IpAddr, Option<u16>)> = None;
        let mut done: bool = false;
        for raw_val in values.iter().rev() {
            for entry in raw_val.rsplit(',') {
                let Some(parsed) = parse_forwarded_ip_port(entry) else {
                    continue;
                };
                hops += 1;
                candidate = Some(parsed);
                if !trusted_table.contains_canonical(parsed.0) || hops >= max_hops {
                    done = true;
                    break;
                }
            }
            if done {
                break;
            }
        }
        let (ip, port): (IpAddr, Option<u16>) = candidate?;
        let scheme: Option<String> = scanned
            .x_forwarded_proto
            .map(str::trim)
            .filter(|s: &&str| !s.is_empty())
            .map(str::to_owned);
        let authority: Option<String> = scanned
            .x_forwarded_host
            .map(str::trim)
            .filter(|s: &&str| !s.is_empty())
            .map(str::to_owned);
        Some(ProxyClientInfo {
            client_ip: ip,
            client_port: port,
            peer_ip: Some(peer_ip),
            scheme,
            authority,
            source: ProxySource::XForwardedFor,
            verified_by_trusted_proxy: true,
        })
    }

    /// Resolves client attribution via pre-scanned `X-Real-IP` from a trusted proxy.
    ///
    /// # Arguments
    ///
    /// - `&str` - Pre-scanned `X-Real-IP` header value.
    /// - `&ScannedProxyHeaders<'_>` - Pre-scanned proxy metadata headers.
    /// - `IpAddr` - Canonical trusted transport peer IP.
    ///
    /// # Returns
    ///
    /// - `Option<ProxyClientInfo>` - Attributed client info when `X-Real-IP` is valid.
    fn resolve_x_real_ip_val(
        &self,
        raw: &str,
        scanned: &ScannedProxyHeaders<'_>,
        peer_ip: IpAddr,
    ) -> Option<ProxyClientInfo> {
        let (ip, port): (IpAddr, Option<u16>) = parse_forwarded_ip_port(raw)?;
        let scheme: Option<String> = scanned
            .x_forwarded_proto
            .map(str::trim)
            .filter(|s: &&str| !s.is_empty())
            .map(str::to_owned);
        let authority: Option<String> = scanned
            .x_forwarded_host
            .map(str::trim)
            .filter(|s: &&str| !s.is_empty())
            .map(str::to_owned);
        Some(ProxyClientInfo {
            client_ip: ip,
            client_port: port,
            peer_ip: Some(peer_ip),
            scheme,
            authority,
            source: ProxySource::XRealIp,
            verified_by_trusted_proxy: true,
        })
    }

    /// Parses an optional raw PROXY Protocol v1 (ASCII) or v2 (hex) header carried on `request`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw header value.
    /// - `IpAddr` - Canonical trusted peer IP.
    ///
    /// # Returns
    ///
    /// - `Result<Option<ProxyClientInfo>, ProxyProtocolError>` - Decoded attribution or parse error.
    fn resolve_raw_proxy_header(
        &self,
        raw: &str,
        peer_ip: IpAddr,
    ) -> Result<Option<ProxyClientInfo>, ProxyProtocolError> {
        let Self { metrics, .. } = self;
        let stripe: &ProxyProtocolMetricStripe = &metrics.stripes[current_proxy_protocol_stripe()];
        let trimmed: &str = raw.trim();
        let header: ProxyHeader = if raw.as_bytes().starts_with(PROXY_V1_PREFIX) {
            if raw.ends_with('\n') {
                self.parse_raw_header(raw.as_bytes())?.0
            } else {
                let mut line_buf: [MaybeUninit<u8>; PROXY_V1_MAX_LEN] =
                    [const { MaybeUninit::uninit() }; PROXY_V1_MAX_LEN];
                let raw_len: usize = raw.len();
                if raw_len + PROXY_V1_CRLF.len() > PROXY_V1_MAX_LEN {
                    let _: u64 = stripe.rejected_malformed.fetch_add(1, Ordering::Relaxed);
                    return Err(ProxyProtocolError::LineTooLong);
                }
                let dst_ptr: *mut u8 = line_buf.as_mut_ptr().cast::<u8>();
                // SAFETY: `raw_len + 2 <= PROXY_V1_MAX_LEN` guarantees in-bounds writes.
                let line_slice: &[u8] = unsafe {
                    copy_nonoverlapping(raw.as_ptr(), dst_ptr, raw_len);
                    copy_nonoverlapping(PROXY_V1_CRLF.as_ptr(), dst_ptr.add(raw_len), 2);
                    slice::from_raw_parts(dst_ptr, raw_len + 2)
                };
                self.parse_raw_header(line_slice)?.0
            }
        } else {
            let mut hex_buf: [u8; MAX_HEX_PROXY_HEADER_BYTES] = [0u8; MAX_HEX_PROXY_HEADER_BYTES];
            let Some(decoded_len) = decode_hex_stack(trimmed, &mut hex_buf) else {
                let _: u64 = stripe.rejected_malformed.fetch_add(1, Ordering::Relaxed);
                return Err(ProxyProtocolError::InvalidSignature);
            };
            self.parse_raw_header(&hex_buf[..decoded_len])?.0
        };
        let Some(src_ip) = header.try_get_source_ip() else {
            return Ok(None);
        };
        let source: ProxySource = match header.get_version() {
            ProxyVersion::V1 => ProxySource::ProxyProtocolV1,
            ProxyVersion::V2 => ProxySource::ProxyProtocolV2,
        };
        Ok(Some(ProxyClientInfo {
            client_ip: ProxyCidrNet::canonicalize_ip(src_ip),
            client_port: header.try_get_source_port(),
            peer_ip: Some(peer_ip),
            scheme: None,
            authority: header.try_get_authority().clone(),
            source,
            verified_by_trusted_proxy: true,
        }))
    }

    /// Evaluates client attribution and returns either `Ok(Option<ProxyClientInfo>)` or a strict rejection kind.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<Option<ProxyClientInfo>, (PendingRejectKind, ProxyProtocolError)>` - Resolved info or strict rejection.
    fn resolve_request_internal(
        &self,
        peer_ip: Option<IpAddr>,
        request: &Request,
    ) -> Result<Option<ProxyClientInfo>, (PendingRejectKind, ProxyProtocolError)> {
        let Self {
            config,
            trusted_table,
            proxy_header_lower,
            metrics,
            ..
        } = self;
        let Some(raw_peer) = peer_ip else {
            return Ok(None);
        };
        let canonical_peer: IpAddr = ProxyCidrNet::canonicalize_ip(raw_peer);
        let headers: &RequestHeaders = request.get_headers();
        if !headers.is_empty() {
            let is_trusted: bool = trusted_table.contains_canonical(canonical_peer);
            let scanned: ScannedProxyHeaders<'_> = scan_proxy_headers(
                headers,
                proxy_header_lower.as_deref(),
                config.get_trust_forwarded(),
                config.get_trust_x_forwarded_for(),
                config.get_trust_x_real_ip(),
                is_trusted,
            );
            if is_trusted {
                if let Some(raw_proxy) = scanned.raw_proxy {
                    match self.resolve_raw_proxy_header(raw_proxy, canonical_peer) {
                        Ok(Some(info)) => return Ok(Some(info)),
                        Ok(None) => {}
                        Err(err) => {
                            if config.get_strict_malformed() {
                                return Err((PendingRejectKind::Malformed, err));
                            }
                        }
                    }
                }
                if let Some(fwd_vals) = scanned.forwarded
                    && let Some(info) = self.resolve_forwarded_vals(fwd_vals, canonical_peer)
                {
                    let _: u64 = metrics.stripes[current_proxy_protocol_stripe()]
                        .forwarded_resolved
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(info));
                }
                if let Some(xff_vals) = scanned.xff
                    && let Some(info) = self.resolve_xff_vals(xff_vals, &scanned, canonical_peer)
                {
                    let _: u64 = metrics.stripes[current_proxy_protocol_stripe()]
                        .forwarded_resolved
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(info));
                }
                if let Some(raw_real) = scanned.x_real_ip
                    && let Some(info) =
                        self.resolve_x_real_ip_val(raw_real, &scanned, canonical_peer)
                {
                    let _: u64 = metrics.stripes[current_proxy_protocol_stripe()]
                        .forwarded_resolved
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(info));
                }
            } else if scanned.raw_proxy.is_some()
                || scanned
                    .forwarded
                    .is_some_and(|v: &VecDeque<String>| !v.is_empty())
                || scanned
                    .xff
                    .is_some_and(|v: &VecDeque<String>| !v.is_empty())
                || scanned.x_real_ip.is_some()
            {
                let _: u64 = metrics.stripes[current_proxy_protocol_stripe()]
                    .untrusted_ignored
                    .fetch_add(1, Ordering::Relaxed);
                if config.get_strict_untrusted() {
                    return Err((
                        PendingRejectKind::Untrusted,
                        ProxyProtocolError::InvalidSignature,
                    ));
                }
            }
        }
        Ok(Some(ProxyClientInfo {
            client_ip: canonical_peer,
            client_port: None,
            peer_ip: Some(canonical_peer),
            scheme: None,
            authority: None,
            source: ProxySource::Peer,
            verified_by_trusted_proxy: false,
        }))
    }

    /// Resolves verified client attribution from transport peer and HTTP headers.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP.
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<Option<ProxyClientInfo>, ProxyProtocolError>` - Resolved client info or strict rejection error.
    pub fn resolve_request(
        &self,
        peer_ip: Option<IpAddr>,
        request: &Request,
    ) -> Result<Option<ProxyClientInfo>, ProxyProtocolError> {
        self.resolve_request_internal(peer_ip, request)
            .map_err(|(_, err): (PendingRejectKind, ProxyProtocolError)| err)
    }

    /// Sends a strict rejection response via prebuilt HTTP/1.1 wire bytes or H2/H3/HEAD-safe framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `PendingRejectKind` - Strict rejection reason.
    pub(crate) async fn send_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        kind: PendingRejectKind,
    ) {
        let Self {
            config,
            prebuilt_malformed_wire,
            prebuilt_untrusted_wire,
            ..
        } = self;
        let is_h11_body: bool = ctx.get_request().get_version().is_http1_1()
            && !ctx.get_request().get_method().is_head();
        if is_h11_body {
            let wire: &[u8] = match kind {
                PendingRejectKind::Malformed => prebuilt_malformed_wire,
                PendingRejectKind::Untrusted => prebuilt_untrusted_wire,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let (status, body): (HttpStatus, &[u8]) = match kind {
            PendingRejectKind::Malformed => (
                config.get_reject_malformed_status(),
                config.get_reject_malformed_body().as_slice(),
            ),
            PendingRejectKind::Untrusted => (
                config.get_reject_untrusted_status(),
                config.get_reject_untrusted_body().as_slice(),
            ),
        };
        ctx.get_mut_response()
            .set_status_code(status.code())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(body);
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Synchronously resolves and attaches [`ProxyClientInfo`], staging strict rejections for async flush.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted; `None` when strict rejection must flush.
    #[inline(always)]
    pub(crate) fn handle_request_sync(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Option<Status> {
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        match self.resolve_request_internal(peer_ip, ctx.get_request()) {
            Ok(Some(info)) => {
                store_client_info(ctx, info);
                Some(Status::Continue)
            }
            Ok(None) => Some(Status::Continue),
            Err((kind, _)) => {
                stage_reject(ctx, kind);
                None
            }
        }
    }

    /// Completes asynchronous hook dispatch, flushing a staged or freshly evaluated strict rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when strictly rejected; `Status::Continue` otherwise.
    pub(crate) async fn handle_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if let Some(kind) = take_staged_reject(ctx) {
            self.send_reject(stream, ctx, kind).await;
            return Status::Reject;
        }
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        match self.resolve_request_internal(peer_ip, ctx.get_request()) {
            Ok(Some(info)) => {
                store_client_info(ctx, info);
                Status::Continue
            }
            Ok(None) => Status::Continue,
            Err((kind, _)) => {
                self.send_reject(stream, ctx, kind).await;
                Status::Reject
            }
        }
    }
}

/// Process-wide singleton management for [`ProxyProtocolPlugin`].
impl ProxyProtocolPlugin {
    /// Initializes `slot` once with a compiled [`ProxyProtocolEngine`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization slot.
    /// - `ProxyProtocolConfig` - Configuration.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub fn init_in(slot: &OnceLock<Self>, config: ProxyProtocolConfig) -> &Self {
        slot.get_or_init(|| Self {
            engine: Arc::new(ProxyProtocolEngine::new(config)),
        })
    }

    /// Initializes the global [`ProxyProtocolPlugin`] singleton.
    ///
    /// # Arguments
    ///
    /// - `ProxyProtocolConfig` - Configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: ProxyProtocolConfig) -> &'static Self {
        Self::init_in(&GLOBAL_PROXY_PROTOCOL_PLUGIN, config)
    }

    /// Returns the global [`ProxyProtocolPlugin`] singleton if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Active plugin.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GLOBAL_PROXY_PROTOCOL_PLUGIN.get()
    }

    /// Returns the shared [`ProxyProtocolEngine`].
    ///
    /// # Returns
    ///
    /// - `&Arc<ProxyProtocolEngine>` - Compiled engine.
    #[inline(always)]
    pub fn get_engine(&self) -> &Arc<ProxyProtocolEngine> {
        let Self { engine } = self;
        engine
    }

    /// Extracts attached [`ProxyClientInfo`] from `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<ProxyClientInfo>` - Attached client info.
    #[inline]
    pub fn client_info_from_context(ctx: &Context) -> Option<ProxyClientInfo> {
        find_attr_ref(ctx.get_attributes(), ATTR_PROXY_CLIENT_INFO)
            .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<ProxyClientInfo>().cloned())
    }

    /// Captures telemetry from the global [`ProxyProtocolPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ProxyProtocolMetricsSnapshot>` - Telemetry snapshot.
    #[inline]
    pub fn metrics() -> Option<ProxyProtocolMetricsSnapshot> {
        Self::get().map(|plugin: &Self| plugin.get_engine().metrics())
    }
}

/// Implements [`ServerHook`] for [`ProxyProtocolHook`].
impl ServerHook for ProxyProtocolHook {
    /// Constructs a per-request [`ProxyProtocolHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path attributing client IPs without async allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/unconfigured; `None` when rejecting.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = ProxyProtocolPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.get_engine().handle_request_sync(stream, ctx)
    }

    /// Asynchronous fallback flushing strict rejection wire bytes or handling direct async dispatch.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when strictly rejected; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = ProxyProtocolPlugin::get() else {
            return Status::Continue;
        };
        plugin.get_engine().handle_request_async(stream, ctx).await
    }
}
