use super::*;

/// Precomputed HMAC-SHA256 key implementation.
impl HmacSha256Key {
    /// Derives precomputed inner and outer SHA-256 midstates from `key`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Precomputed HMAC key state.
    #[inline]
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut key_block: [u8; 64] = [0u8; 64];
        if key.len() > 64 {
            let hashed: [u8; 32] = JwtCodec::sha256(key);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad: [u8; 64] = [0u8; 64];
        let mut opad: [u8; 64] = [0u8; 64];
        let mut i: usize = 0;
        while i < 64 {
            ipad[i] = key_block[i] ^ 0x36;
            opad[i] = key_block[i] ^ 0x5c;
            i += 1;
        }
        let mut inner_state: [u32; 8] = SHA256_INIT;
        let mut outer_state: [u32; 8] = SHA256_INIT;
        sha256_compress(&mut inner_state, &ipad);
        sha256_compress(&mut outer_state, &opad);
        Self {
            inner_state,
            outer_state,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            has_sha2_hw: has_aarch64_sha2(),
        }
    }

    /// Computes the HMAC-SHA256 tag of `data` using the portable software SHA-256 kernel.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input message bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub(crate) fn mac_sw(&self, data: &[u8]) -> [u8; 32] {
        let Self {
            inner_state,
            outer_state,
            ..
        } = *self;
        let inner_words: [u32; 8] = sha256_finish_words_sw(inner_state, 64, data);
        let outer_w: [u32; 16] = [
            inner_words[0],
            inner_words[1],
            inner_words[2],
            inner_words[3],
            inner_words[4],
            inner_words[5],
            inner_words[6],
            inner_words[7],
            HMAC_OUTER_PAD_M2[0],
            0,
            0,
            0,
            0,
            0,
            0,
            HMAC_OUTER_PAD_M3[3],
        ];
        let mut state: [u32; 8] = outer_state;
        sha256_compress_words_sw(&mut state, outer_w);
        sha256_words_to_bytes(state)
    }

    /// Computes the HMAC-SHA256 tag using hardware or software according to `use_hw`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input message bytes.
    /// - `bool` - Whether ARMv8 hardware SHA-256 instructions are available.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[inline(always)]
    pub(crate) fn mac_dispatch(&self, data: &[u8], use_hw: bool) -> [u8; 32] {
        let Self {
            inner_state,
            outer_state,
            ..
        } = *self;
        if use_hw {
            unsafe { hmac_sha256_mac_aarch64(&inner_state, &outer_state, data) }
        } else {
            self.mac_sw(data)
        }
    }

    /// Computes the HMAC-SHA256 tag of `data` using the precomputed key midstates.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input message bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub(crate) fn mac(&self, data: &[u8]) -> [u8; 32] {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            let Self { has_sha2_hw, .. } = *self;
            self.mac_dispatch(data, has_sha2_hw)
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
        {
            self.mac_sw(data)
        }
    }
}

/// Stack-backed JSON serialization buffer implementation.
impl StackJsonBuf {
    /// Creates an empty [`StackJsonBuf`] without zero-initializing the stack buffer or allocating.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty stack buffer.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            stack: [MaybeUninit::uninit(); JWT_STACK_ENCODE_CAP],
            len: 0,
            heap: None,
        }
    }

    /// Appends a single byte into stack storage or spills seamlessly to the heap.
    ///
    /// # Arguments
    ///
    /// - `u8` - Byte to append.
    #[inline(always)]
    pub(crate) fn push_byte(&mut self, byte: u8) {
        let Self { stack, len, heap } = self;
        if let Some(vec) = heap {
            vec.push(byte);
            return;
        }
        if *len < stack.len() {
            stack[*len].write(byte);
            *len += 1;
        } else {
            let mut vec: Vec<u8> = Vec::with_capacity(*len + 64);
            // SAFETY: `0..*len` bytes of `stack` were previously initialized.
            let init_slice: &[u8] = unsafe { RawCast::uninit_slice_assume_init(stack, *len) };
            vec.extend_from_slice(init_slice);
            vec.push(byte);
            *heap = Some(vec);
        }
    }

    /// Appends a byte slice into stack storage or spills seamlessly to the heap.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Source byte slice.
    #[inline(always)]
    pub(crate) fn push_slice(&mut self, buf: &[u8]) {
        let Self { stack, len, heap } = self;
        if let Some(vec) = heap {
            vec.extend_from_slice(buf);
            return;
        }
        let next_len: usize = len.saturating_add(buf.len());
        if next_len <= stack.len() {
            // SAFETY: `next_len <= stack.len()` so `stack[*len..next_len]` is in bounds and non-overlapping.
            unsafe {
                copy_nonoverlapping(
                    buf.as_ptr(),
                    stack.as_mut_ptr().add(*len).cast::<u8>(),
                    buf.len(),
                );
            }
            *len = next_len;
        } else {
            let mut vec: Vec<u8> = Vec::with_capacity(next_len + 64);
            // SAFETY: `0..*len` bytes of `stack` were previously initialized.
            let init_slice: &[u8] = unsafe { RawCast::uninit_slice_assume_init(stack, *len) };
            vec.extend_from_slice(init_slice);
            vec.extend_from_slice(buf);
            *heap = Some(vec);
        }
    }

    /// Returns the written bytes as a contiguous slice.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Written JSON bytes.
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        let Self { stack, len, heap } = self;
        match heap {
            Some(buf) => buf.as_slice(),
            // SAFETY: `0..*len` bytes of `stack` were initialized by `push_byte`/`push_slice`.
            None => unsafe { RawCast::uninit_slice_assume_init(stack, *len) },
        }
    }
}

/// Implements [`Write`] for [`StackJsonBuf`].
impl Write for StackJsonBuf {
    /// Appends `buf` to stack storage or spills seamlessly to the heap.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Source byte slice.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of bytes written.
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.push_slice(buf);
        Ok(buf.len())
    }

    /// No-op flush for in-memory buffer.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - Always `Ok(())`.
    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Formatting for [`AuthError`].
impl Display for AuthError {
    /// Formats a human-readable error summary for [`AuthError`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredentials => f.write_str(MSG_AUTH_MISSING),
            Self::InvalidCredentials => f.write_str(MSG_AUTH_INVALID),
            Self::TokenExpired => f.write_str(MSG_AUTH_EXPIRED),
            Self::TokenNotYetValid => f.write_str(MSG_AUTH_NOT_YET_VALID),
            Self::UnsupportedAlgorithm => f.write_str(MSG_AUTH_UNSUPPORTED_ALG),
            Self::ClaimMismatch => f.write_str(MSG_AUTH_CLAIM_MISMATCH),
            Self::Forbidden => f.write_str(MSG_AUTH_FORBIDDEN),
        }
    }
}

/// Implements [`Error`] for [`AuthError`].
impl Error for AuthError {}

/// Single-pass Serde serialization for [`JwtClaims`] without `#[serde(flatten)]` overhead.
impl Serialize for JwtClaims {
    /// Serializes standard claims and flattened `extra` entries directly into a JSON map.
    ///
    /// # Arguments
    ///
    /// - `S` - Serde serializer.
    ///
    /// # Returns
    ///
    /// - `Result<S::Ok, S::Error>` - Serialized representation or error.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let Self {
            sub,
            iss,
            aud,
            exp,
            nbf,
            iat,
            jti,
            roles,
            extra,
        } = self;
        let mut field_count: usize = 1 + extra.len();
        if iss.is_some() {
            field_count += 1;
        }
        if aud.is_some() {
            field_count += 1;
        }
        if exp.is_some() {
            field_count += 1;
        }
        if nbf.is_some() {
            field_count += 1;
        }
        if iat.is_some() {
            field_count += 1;
        }
        if jti.is_some() {
            field_count += 1;
        }
        if !roles.is_empty() {
            field_count += 1;
        }
        let mut map: S::SerializeMap = serializer.serialize_map(Some(field_count))?;
        map.serialize_entry(CLAIM_SUB, sub)?;
        if let Some(val) = iss {
            map.serialize_entry(CLAIM_ISS, val)?;
        }
        if let Some(val) = aud {
            map.serialize_entry(CLAIM_AUD, val)?;
        }
        if let Some(val) = exp {
            map.serialize_entry(CLAIM_EXP, val)?;
        }
        if let Some(val) = nbf {
            map.serialize_entry(CLAIM_NBF, val)?;
        }
        if let Some(val) = iat {
            map.serialize_entry(CLAIM_IAT, val)?;
        }
        if let Some(val) = jti {
            map.serialize_entry(CLAIM_JTI, val)?;
        }
        if !roles.is_empty() {
            map.serialize_entry(CLAIM_ROLES, roles)?;
        }
        for (k, v) in extra {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

/// Zero-allocation Serde [`Visitor`] implementation for [`JwtClaimField`].
impl<'de> Visitor<'de> for JwtClaimFieldVisitor {
    type Value = JwtClaimField;

    /// Describes the expected JSON object key for error diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_JWT_FIELD)
    }

    /// Matches borrowed JSON object keys against standard JWT claims without allocating.
    ///
    /// # Arguments
    ///
    /// - `&str` - Decoded JSON key string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Matched field variant.
    #[inline]
    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(match value {
            CLAIM_SUB => JwtClaimField::Sub,
            CLAIM_ISS => JwtClaimField::Iss,
            CLAIM_AUD => JwtClaimField::Aud,
            CLAIM_EXP => JwtClaimField::Exp,
            CLAIM_NBF => JwtClaimField::Nbf,
            CLAIM_IAT => JwtClaimField::Iat,
            CLAIM_JTI => JwtClaimField::Jti,
            CLAIM_ROLES => JwtClaimField::Roles,
            _ => JwtClaimField::Extra(value.to_owned()),
        })
    }

    /// Matches owned JSON object keys without re-allocating when storing into `extra`.
    ///
    /// # Arguments
    ///
    /// - `String` - Owned decoded JSON key string.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, E>` - Matched field variant.
    #[inline]
    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(match value.as_str() {
            CLAIM_SUB => JwtClaimField::Sub,
            CLAIM_ISS => JwtClaimField::Iss,
            CLAIM_AUD => JwtClaimField::Aud,
            CLAIM_EXP => JwtClaimField::Exp,
            CLAIM_NBF => JwtClaimField::Nbf,
            CLAIM_IAT => JwtClaimField::Iat,
            CLAIM_JTI => JwtClaimField::Jti,
            CLAIM_ROLES => JwtClaimField::Roles,
            _ => JwtClaimField::Extra(value),
        })
    }
}

/// Implements [`Deserialize`] for [`JwtClaimField`] using `deserialize_identifier`.
impl<'de> Deserialize<'de> for JwtClaimField {
    /// Deserializes a JSON claim field name with zero heap allocation for standard claims.
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Parsed claim field discriminator.
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_identifier(JwtClaimFieldVisitor)
    }
}

/// Zero-buffering Serde [`Visitor`] implementation for [`JwtClaims`].
impl<'de> Visitor<'de> for JwtClaimsVisitor {
    type Value = JwtClaims;

    /// Describes the expected input structure for Serde error diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTING_JWT_CLAIMS)
    }

    /// Streams map entries directly into [`JwtClaims`] without buffering into `Content` trees.
    ///
    /// # Arguments
    ///
    /// - `A` - Serde map access iterator.
    ///
    /// # Returns
    ///
    /// - `Result<Self::Value, A::Error>` - Deserialized [`JwtClaims`] or error.
    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen: u8 = 0;
        let mut sub: Option<String> = None;
        let mut iss: Option<String> = None;
        let mut aud: Option<String> = None;
        let mut exp: Option<u64> = None;
        let mut nbf: Option<u64> = None;
        let mut iat: Option<u64> = None;
        let mut jti: Option<String> = None;
        let mut roles: Option<Vec<String>> = None;
        let mut extra: HashMap<String, Value> = HashMap::new();
        while let Some(field) = map.next_key::<JwtClaimField>()? {
            match field {
                JwtClaimField::Sub => {
                    if (seen & CLAIM_BIT_SUB) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_SUB));
                    }
                    seen |= CLAIM_BIT_SUB;
                    sub = Some(map.next_value()?);
                }
                JwtClaimField::Iss => {
                    if (seen & CLAIM_BIT_ISS) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_ISS));
                    }
                    seen |= CLAIM_BIT_ISS;
                    iss = map.next_value()?;
                }
                JwtClaimField::Aud => {
                    if (seen & CLAIM_BIT_AUD) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_AUD));
                    }
                    seen |= CLAIM_BIT_AUD;
                    aud = map.next_value()?;
                }
                JwtClaimField::Exp => {
                    if (seen & CLAIM_BIT_EXP) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_EXP));
                    }
                    seen |= CLAIM_BIT_EXP;
                    exp = map.next_value()?;
                }
                JwtClaimField::Nbf => {
                    if (seen & CLAIM_BIT_NBF) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_NBF));
                    }
                    seen |= CLAIM_BIT_NBF;
                    nbf = map.next_value()?;
                }
                JwtClaimField::Iat => {
                    if (seen & CLAIM_BIT_IAT) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_IAT));
                    }
                    seen |= CLAIM_BIT_IAT;
                    iat = map.next_value()?;
                }
                JwtClaimField::Jti => {
                    if (seen & CLAIM_BIT_JTI) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_JTI));
                    }
                    seen |= CLAIM_BIT_JTI;
                    jti = map.next_value()?;
                }
                JwtClaimField::Roles => {
                    if (seen & CLAIM_BIT_ROLES) != 0 {
                        return Err(<A::Error as de::Error>::duplicate_field(CLAIM_ROLES));
                    }
                    seen |= CLAIM_BIT_ROLES;
                    roles = Some(map.next_value()?);
                }
                JwtClaimField::Extra(key) => {
                    let value: Value = map.next_value()?;
                    extra.insert(key, value);
                }
            }
        }
        let sub: String = sub.ok_or_else(|| <A::Error as de::Error>::missing_field(CLAIM_SUB))?;
        Ok(JwtClaims {
            sub,
            iss,
            aud,
            exp,
            nbf,
            iat,
            jti,
            roles: roles.unwrap_or_default(),
            extra,
        })
    }
}

/// Single-pass Serde deserialization for [`JwtClaims`] without `#[serde(flatten)]` buffering.
impl<'de> Deserialize<'de> for JwtClaims {
    /// Deserializes a JSON claims object directly via [`JwtClaimsVisitor`].
    ///
    /// # Arguments
    ///
    /// - `D` - Serde deserializer.
    ///
    /// # Returns
    ///
    /// - `Result<Self, D::Error>` - Deserialized [`JwtClaims`] or error.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(JwtClaimsVisitor)
    }
}

/// Inherent implementation of [`JwtClaims`].
impl JwtClaims {
    /// Creates a minimal [`JwtClaims`] payload for `subject` expiring in `ttl_secs`.
    ///
    /// # Arguments
    ///
    /// - `S` - Subject identifier convertible into `String`.
    /// - `u64` - Lifetime in seconds from current Unix time.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed claims payload.
    pub fn new<S>(subject: S, ttl_secs: u64) -> Self
    where
        S: Into<String>,
    {
        let now: u64 = JwtCodec::auth_now_secs();
        Self {
            sub: subject.into(),
            iss: None,
            aud: None,
            exp: Some(now.saturating_add(ttl_secs)),
            nbf: Some(now),
            iat: Some(now),
            jti: None,
            roles: Vec::new(),
            extra: HashMap::new(),
        }
    }

    /// Attaches RBAC roles to this claims payload.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of role names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated claims payload.
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_roles(roles.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the `iss` issuer claim.
    ///
    /// # Arguments
    ///
    /// - `S` - Issuer identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated claims payload.
    pub fn with_issuer<S>(mut self, issuer: S) -> Self
    where
        S: Into<String>,
    {
        self.set_iss(Some(issuer.into()));
        self
    }

    /// Sets the `aud` audience claim.
    ///
    /// # Arguments
    ///
    /// - `S` - Audience identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated claims payload.
    pub fn with_audience<S>(mut self, audience: S) -> Self
    where
        S: Into<String>,
    {
        self.set_aud(Some(audience.into()));
        self
    }
}

/// Inherent implementation of [`JwtCodec`].
impl JwtCodec {
    /// Returns the current Unix epoch timestamp in whole seconds.
    ///
    /// # Returns
    ///
    /// - `u64` - Seconds since Unix epoch.
    #[inline(always)]
    pub fn auth_now_secs() -> u64 {
        let anchor: &AuthClockAnchor = AUTH_CLOCK_ANCHOR.get_or_init(|| {
            let unix_secs: u64 = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|dur: Duration| dur.as_secs())
                .unwrap_or(0);
            AuthClockAnchor {
                instant: Instant::now(),
                unix_secs,
            }
        });
        anchor
            .unix_secs
            .wrapping_add(anchor.instant.elapsed().as_secs())
    }

    /// Computes the FIPS 180-4 SHA-256 digest of `data`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        sha256_finish_from(SHA256_INIT, 0, data)
    }

    /// Computes the RFC 4231 HMAC-SHA256 tag of `data` under `key` with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret key bytes.
    /// - `&[u8]` - Input message bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            hmac_sha256_dispatch(key, data, has_aarch64_sha2())
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
        {
            HmacSha256Key::new(key).mac(data)
        }
    }

    /// Compares two byte slices in constant time with respect to their contents.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - First byte slice.
    /// - `&[u8]` - Second byte slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when lengths and bytes are identical.
    #[inline]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let (a_chunks, a_tail): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
        let (b_chunks, b_tail): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
        let mut diff64: u64 = 0;
        for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
            diff64 |= u64::from_ne_bytes(*ac) ^ u64::from_ne_bytes(*bc);
        }
        let mut diff8: u8 = 0;
        for (&ab, &bb) in a_tail.iter().zip(b_tail.iter()) {
            diff8 |= ab ^ bb;
        }
        (diff64 | u64::from(diff8)) == 0
    }

    /// Encodes `input` using unpadded RFC 4648 base64url.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw bytes to encode.
    ///
    /// # Returns
    ///
    /// - `String` - Unpadded base64url string.
    #[inline]
    pub fn base64url_encode(input: &[u8]) -> String {
        let mut buf: Vec<u8> = Vec::with_capacity((input.len() * 4).div_ceil(3));
        base64url_encode_into(input, &mut buf);
        unsafe { String::from_utf8_unchecked(buf) }
    }

    /// Decodes an unpadded RFC 4648 base64url string.
    ///
    /// # Arguments
    ///
    /// - `&str` - Base64url-encoded string.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<u8>>` - Decoded bytes, or `None` if malformed.
    #[inline]
    pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
        decode_base64_inner(input, true)
    }

    /// Decodes a standard RFC 4648 base64 string (used by HTTP Basic authentication).
    ///
    /// # Arguments
    ///
    /// - `&str` - Standard base64-encoded string.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<u8>>` - Decoded bytes, or `None` if malformed.
    #[inline]
    pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
        decode_base64_inner(input, false)
    }

    /// Creates an HS256 [`JwtCodec`] signed and verified with `secret`.
    ///
    /// # Arguments
    ///
    /// - `S` - Shared HMAC-SHA256 secret bytes convertible into `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready JWT codec with 60 s default clock-skew leeway.
    pub fn new<S>(secret: S) -> Self
    where
        S: Into<Vec<u8>>,
    {
        let default_secret: Vec<u8> = secret.into();
        let default_hmac: HmacSha256Key = HmacSha256Key::new(&default_secret);
        Self {
            default_secret,
            default_hmac,
            active_default_hmac: default_hmac,
            default_kid: None,
            default_header_b64: DEFAULT_HS256_HEADER_B64.to_owned(),
            keyring: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            keyring_hmac: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            leeway_secs: DEFAULT_JWT_LEEWAY_SECS,
            required_issuer: None,
            required_audience: None,
        }
    }

    /// Registers an additional verification key under `kid` for seamless key rotation.
    ///
    /// # Arguments
    ///
    /// - `K` - Key identifier convertible into `String`.
    /// - `S` - Secret bytes for this `kid`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated codec.
    pub fn with_key<K, S>(mut self, kid: K, secret: S) -> Self
    where
        K: Into<String>,
        S: Into<Vec<u8>>,
    {
        let Self {
            active_default_hmac,
            default_kid,
            keyring,
            keyring_hmac,
            ..
        } = &mut self;
        let kid_str: String = kid.into();
        let secret_bytes: Vec<u8> = secret.into();
        let precomputed: HmacSha256Key = HmacSha256Key::new(&secret_bytes);
        if default_kid.as_deref() == Some(kid_str.as_str()) {
            *active_default_hmac = precomputed;
        }
        keyring.insert(kid_str.clone(), secret_bytes);
        keyring_hmac.insert(kid_str, precomputed);
        self
    }

    /// Sets the default `kid` stamped on newly encoded tokens (and registers its secret if absent).
    ///
    /// # Arguments
    ///
    /// - `K` - Active signing key identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated codec.
    pub fn with_default_kid<K>(mut self, kid: K) -> Self
    where
        K: Into<String>,
    {
        let Self {
            default_kid,
            default_secret,
            default_hmac,
            active_default_hmac,
            default_header_b64,
            keyring,
            keyring_hmac,
            ..
        } = &mut self;
        let kid_str: String = kid.into();
        if let Some(existing) = keyring_hmac.get(&kid_str) {
            *active_default_hmac = *existing;
        } else {
            keyring.insert(kid_str.clone(), default_secret.clone());
            keyring_hmac.insert(kid_str.clone(), *default_hmac);
            *active_default_hmac = *default_hmac;
        }
        *default_header_b64 = encode_hs256_header_b64(Some(&kid_str));
        *default_kid = Some(kid_str);
        self
    }

    /// Sets the allowed clock-skew leeway in seconds for `exp` and `nbf` checks.
    ///
    /// # Arguments
    ///
    /// - `u64` - Leeway in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated codec.
    pub fn with_leeway_secs(mut self, leeway_secs: u64) -> Self {
        let Self {
            leeway_secs: slot, ..
        } = &mut self;
        *slot = leeway_secs;
        self
    }

    /// Requires every decoded token's `iss` claim to match `issuer`.
    ///
    /// # Arguments
    ///
    /// - `S` - Required issuer string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated codec.
    pub fn with_required_issuer<S>(mut self, issuer: S) -> Self
    where
        S: Into<String>,
    {
        let Self {
            required_issuer, ..
        } = &mut self;
        *required_issuer = Some(issuer.into());
        self
    }

    /// Requires every decoded token's `aud` claim to match `audience`.
    ///
    /// # Arguments
    ///
    /// - `S` - Required audience string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated codec.
    pub fn with_required_audience<S>(mut self, audience: S) -> Self
    where
        S: Into<String>,
    {
        let Self {
            required_audience, ..
        } = &mut self;
        *required_audience = Some(audience.into());
        self
    }

    /// Encodes and signs `claims` into a compact HS256 JWT (`header.payload.signature`).
    ///
    /// # Arguments
    ///
    /// - `&JwtClaims` - Claims payload to sign.
    ///
    /// # Returns
    ///
    /// - `Result<String, AuthError>` - Compact JWT string, or [`AuthError::InvalidCredentials`] on serialization failure.
    pub fn encode(&self, claims: &JwtClaims) -> Result<String, AuthError> {
        let Self {
            active_default_hmac,
            default_header_b64,
            ..
        } = self;
        let mut claims_buf: StackJsonBuf = StackJsonBuf::new();
        write_jwt_claims_json(claims, &mut claims_buf)?;
        let claims_json: &[u8] = claims_buf.as_slice();
        let claims_b64_len: usize = (claims_json.len() * 4).div_ceil(3);
        let total_len: usize = default_header_b64.len() + 1 + claims_b64_len + 1 + HMAC_SIG_B64_LEN;
        let mut token_bytes: Vec<u8> = Vec::with_capacity(total_len);
        token_bytes.extend_from_slice(default_header_b64.as_bytes());
        token_bytes.push(ASCII_DOT);
        base64url_encode_into(claims_json, &mut token_bytes);
        let mac: [u8; 32] = active_default_hmac.mac(&token_bytes);
        token_bytes.push(ASCII_DOT);
        base64url_encode_into(&mac, &mut token_bytes);
        Ok(unsafe { String::from_utf8_unchecked(token_bytes) })
    }

    /// Verifies and decodes a compact HS256 JWT, lazily querying system time only when `exp`/`nbf` claims exist.
    ///
    /// # Arguments
    ///
    /// - `&str` - Compact JWT string (`header.payload.signature`).
    /// - `Option<u64>` - Explicit Unix timestamp override, or `None` to query system time lazily.
    ///
    /// # Returns
    ///
    /// - `Result<JwtClaims, AuthError>` - Verified [`JwtClaims`] or detailed [`AuthError`].
    #[inline]
    fn decode_inner(&self, token: &str, now_override: Option<u64>) -> Result<JwtClaims, AuthError> {
        let Self {
            default_hmac,
            active_default_hmac,
            default_header_b64,
            keyring_hmac,
            leeway_secs,
            required_issuer,
            required_audience,
            ..
        } = self;
        let bytes: &[u8] = token.as_bytes();
        let def_hdr_len: usize = default_header_b64.len();
        let (hmac_key, payload_b64, sig_b64, signed_len): (&HmacSha256Key, &str, &str, usize) =
            if bytes.len() > def_hdr_len + HMAC_SIG_B64_LEN + 2
                && bytes[def_hdr_len] == ASCII_DOT
                && bytes[bytes.len() - HMAC_SIG_B64_LEN - 1] == ASCII_DOT
                && &bytes[..def_hdr_len] == default_header_b64.as_bytes()
            {
                let second_dot: usize = bytes.len() - HMAC_SIG_B64_LEN - 1;
                (
                    active_default_hmac,
                    &token[def_hdr_len + 1..second_dot],
                    &token[second_dot + 1..],
                    second_dot,
                )
            } else {
                let (header_b64, rest): (&str, &str) =
                    token.split_once('.').ok_or(AuthError::InvalidCredentials)?;
                let (payload_b64, sig_b64): (&str, &str) =
                    rest.split_once('.').ok_or(AuthError::InvalidCredentials)?;
                if sig_b64.contains('.')
                    || header_b64.is_empty()
                    || payload_b64.is_empty()
                    || sig_b64.is_empty()
                {
                    return Err(AuthError::InvalidCredentials);
                }
                let key: &HmacSha256Key = if header_b64 == default_header_b64.as_str() {
                    active_default_hmac
                } else if header_b64 == DEFAULT_HS256_HEADER_B64 {
                    default_hmac
                } else {
                    let trimmed_hdr: &[u8] = header_b64.trim_end_matches('=').as_bytes();
                    let decoded_hdr_len: usize = (trimmed_hdr.len() * 3) / 4;
                    let mut hdr_stack: [MaybeUninit<u8>; JWT_STACK_HEADER_CAP] =
                        [const { MaybeUninit::uninit() }; JWT_STACK_HEADER_CAP];
                    let hdr_heap: Vec<u8>;
                    let hdr_slice: &[u8] = if decoded_hdr_len <= JWT_STACK_HEADER_CAP {
                        let written: usize = decode_base64_into_uninit(
                            trimmed_hdr,
                            &BASE64URL_DECODE_TABLE,
                            &mut hdr_stack,
                        )
                        .ok_or(AuthError::InvalidCredentials)?;
                        // SAFETY: `decode_base64_into_uninit` initialized `0..written` bytes of `hdr_stack`.
                        unsafe { RawCast::uninit_slice_assume_init(&hdr_stack, written) }
                    } else {
                        hdr_heap = JwtCodec::base64url_decode(header_b64)
                            .ok_or(AuthError::InvalidCredentials)?;
                        &hdr_heap
                    };
                    let header: JwtHeaderRef<'_> =
                        from_slice(hdr_slice).map_err(|_| AuthError::InvalidCredentials)?;
                    if header.alg.as_ref() != JWT_ALG_HS256 {
                        return Err(AuthError::UnsupportedAlgorithm);
                    }
                    match header.kid.as_deref() {
                        Some(kid) => keyring_hmac.get(kid).ok_or(AuthError::InvalidCredentials)?,
                        None => default_hmac,
                    }
                };
                (
                    key,
                    payload_b64,
                    sig_b64,
                    header_b64.len() + 1 + payload_b64.len(),
                )
            };
        let provided_sig: [u8; 32] =
            decode_base64url_32(sig_b64).ok_or(AuthError::InvalidCredentials)?;
        let expected_mac: [u8; 32] = hmac_key.mac(&bytes[..signed_len]);
        if !constant_time_eq_32(&provided_sig, &expected_mac) {
            return Err(AuthError::InvalidCredentials);
        }
        let raw_payload: &[u8] = payload_b64.as_bytes();
        let trimmed_payload: &[u8] = if raw_payload.last() == Some(&b'=') {
            payload_b64.trim_end_matches('=').as_bytes()
        } else {
            raw_payload
        };
        let decoded_payload_len: usize = (trimmed_payload.len() * 3) / 4;
        let claims: JwtClaims = if decoded_payload_len <= JWT_STACK_FAST_PAYLOAD_CAP {
            let mut fast_stack: [MaybeUninit<u8>; JWT_STACK_FAST_PAYLOAD_CAP] =
                [const { MaybeUninit::uninit() }; JWT_STACK_FAST_PAYLOAD_CAP];
            let written: usize = decode_base64_into_uninit(
                trimmed_payload,
                &BASE64URL_DECODE_TABLE,
                &mut fast_stack,
            )
            .ok_or(AuthError::InvalidCredentials)?;
            // SAFETY: `decode_base64_into_uninit` initialized `0..written` bytes of `fast_stack`.
            let slice: &[u8] = unsafe { RawCast::uninit_slice_assume_init(&fast_stack, written) };
            parse_jwt_claims_slice(slice)?
        } else if decoded_payload_len <= JWT_STACK_PAYLOAD_CAP {
            let mut payload_stack: [MaybeUninit<u8>; JWT_STACK_PAYLOAD_CAP] =
                [const { MaybeUninit::uninit() }; JWT_STACK_PAYLOAD_CAP];
            let written: usize = decode_base64_into_uninit(
                trimmed_payload,
                &BASE64URL_DECODE_TABLE,
                &mut payload_stack,
            )
            .ok_or(AuthError::InvalidCredentials)?;
            // SAFETY: `decode_base64_into_uninit` initialized `0..written` bytes of `payload_stack`.
            let slice: &[u8] =
                unsafe { RawCast::uninit_slice_assume_init(&payload_stack, written) };
            parse_jwt_claims_slice(slice)?
        } else {
            let payload_heap: Vec<u8> =
                JwtCodec::base64url_decode(payload_b64).ok_or(AuthError::InvalidCredentials)?;
            parse_jwt_claims_slice(&payload_heap)?
        };
        let JwtClaims {
            iss, aud, exp, nbf, ..
        } = &claims;
        if exp.is_some() || nbf.is_some() {
            let now_secs: u64 = now_override.unwrap_or_else(JwtCodec::auth_now_secs);
            if let Some(exp_val) = *exp
                && now_secs > exp_val.saturating_add(*leeway_secs)
            {
                return Err(AuthError::TokenExpired);
            }
            if let Some(nbf_val) = *nbf
                && now_secs.saturating_add(*leeway_secs) < nbf_val
            {
                return Err(AuthError::TokenNotYetValid);
            }
        }
        if let Some(expected_iss) = required_issuer
            && iss.as_deref() != Some(expected_iss.as_str())
        {
            return Err(AuthError::ClaimMismatch);
        }
        if let Some(expected_aud) = required_audience
            && aud.as_deref() != Some(expected_aud.as_str())
        {
            return Err(AuthError::ClaimMismatch);
        }
        Ok(claims)
    }

    /// Verifies and decodes a compact HS256 JWT at timestamp `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Compact JWT string (`header.payload.signature`).
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<JwtClaims, AuthError>` - Verified [`JwtClaims`] or detailed [`AuthError`].
    pub fn decode_at(&self, token: &str, now_secs: u64) -> Result<JwtClaims, AuthError> {
        self.decode_inner(token, Some(now_secs))
    }

    /// Verifies and decodes a compact HS256 JWT against current system time.
    ///
    /// # Arguments
    ///
    /// - `&str` - Compact JWT string.
    ///
    /// # Returns
    ///
    /// - `Result<JwtClaims, AuthError>` - Verified [`JwtClaims`] or [`AuthError`].
    pub fn decode(&self, token: &str) -> Result<JwtClaims, AuthError> {
        self.decode_inner(token, None)
    }
}

/// Inherent helpers for [`AuthPrincipal`].
impl AuthPrincipal {
    /// Checks whether this principal possesses `role`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Role name to check.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the role is granted.
    #[inline]
    pub fn has_role(&self, role: &str) -> bool {
        self.get_roles().iter().any(|item: &String| item == role)
    }
}

/// Inherent implementation of [`JwtAuthenticator`].
impl JwtAuthenticator {
    /// Creates a [`JwtAuthenticator`] backed by `codec`.
    ///
    /// # Arguments
    ///
    /// - `JwtCodec` - Configured HS256 codec.
    ///
    /// # Returns
    ///
    /// - `Self` - Bearer JWT authenticator.
    pub fn new(codec: JwtCodec) -> Self {
        Self { codec }
    }
}

/// Implements [`Authenticator`] for [`JwtAuthenticator`].
impl Authenticator for JwtAuthenticator {
    /// Authenticates `Authorization: Bearer <token>` requests via [`JwtCodec`].
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `AuthFuture<'a>` - Future resolving to [`AuthPrincipal`] or [`AuthError`].
    fn authenticate<'a>(&'a self, ctx: &'a Context) -> AuthFuture<'a> {
        let result: Result<AuthPrincipal, AuthError> = self.eval_sync(ctx);
        Box::pin(async move { result })
    }

    /// Evaluates Bearer JWT verification synchronously without `Box::pin` allocation.
    ///
    /// # Arguments
    ///
    /// - `&Self` - Shared reference to self.
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<Result<AuthPrincipal, AuthError>>` - Always `Some` with the verification result.
    #[inline]
    fn authenticate_sync(&self, ctx: &Context) -> Option<Result<AuthPrincipal, AuthError>> {
        Some(self.eval_sync(ctx))
    }
}

/// Synchronous JWT authentication helper for [`JwtAuthenticator`].
impl JwtAuthenticator {
    /// Verifies `Authorization: Bearer <token>` synchronously.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Result<AuthPrincipal, AuthError>` - Verified principal or authentication error.
    #[inline]
    fn eval_sync(&self, ctx: &Context) -> Result<AuthPrincipal, AuthError> {
        let Self { codec } = self;
        match request_header_back(ctx.get_request(), AUTHORIZATION) {
            None => Err(AuthError::MissingCredentials),
            Some(header) => match strip_auth_scheme(header, PREFIX_BEARER) {
                None => Err(AuthError::MissingCredentials),
                Some(token) => codec.decode(token).map(|claims: JwtClaims| AuthPrincipal {
                    subject: claims.get_sub().clone(),
                    roles: claims.get_roles().clone(),
                    scheme: AuthScheme::BearerJwt,
                    claims: Some(claims),
                }),
            },
        }
    }
}

/// Default construction for [`ApiKeyAuthenticator`].
impl Default for ApiKeyAuthenticator {
    /// Constructs an empty [`ApiKeyAuthenticator`] reading `X-Api-Key`.
    fn default() -> Self {
        Self::new(X_API_KEY)
    }
}

/// Inherent implementation of [`ApiKeyAuthenticator`].
impl ApiKeyAuthenticator {
    /// Creates an [`ApiKeyAuthenticator`] reading `header_name`.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty API-key authenticator.
    pub fn new<H>(header_name: H) -> Self
    where
        H: Into<String>,
    {
        Self {
            header_name: header_name.into().to_ascii_lowercase(),
            entries: Vec::new(),
            key_index: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
        }
    }

    /// Registers an allowed API key associated with `subject` and `roles`.
    ///
    /// # Arguments
    ///
    /// - `K` - Secret API key string.
    /// - `S` - Subject name assigned when matched.
    /// - `I` - Iterator of role names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated authenticator.
    pub fn with_key<K, S, I, R>(mut self, api_key: K, subject: S, roles: I) -> Self
    where
        K: Into<String>,
        S: Into<String>,
        I: IntoIterator<Item = R>,
        R: Into<String>,
    {
        let Self {
            entries, key_index, ..
        } = &mut self;
        let key_bytes: Vec<u8> = api_key.into().into_bytes();
        let idx: usize = entries.len();
        let digest: [u8; 32] = JwtCodec::sha256(&key_bytes);
        key_index.insert(digest, idx);
        entries.push((
            key_bytes,
            subject.into(),
            roles.into_iter().map(Into::into).collect(),
        ));
        self
    }
}

/// Implements [`Authenticator`] for [`ApiKeyAuthenticator`].
impl Authenticator for ApiKeyAuthenticator {
    /// Authenticates incoming API key headers using constant-time key comparisons.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `AuthFuture<'a>` - Future resolving to [`AuthPrincipal`] or [`AuthError`].
    fn authenticate<'a>(&'a self, ctx: &'a Context) -> AuthFuture<'a> {
        let result: Result<AuthPrincipal, AuthError> = self.eval_sync(ctx);
        Box::pin(async move { result })
    }

    /// Evaluates API-key verification synchronously without `Box::pin` allocation.
    ///
    /// # Arguments
    ///
    /// - `&Self` - Shared reference to self.
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<Result<AuthPrincipal, AuthError>>` - Always `Some` with the verification result.
    #[inline]
    fn authenticate_sync(&self, ctx: &Context) -> Option<Result<AuthPrincipal, AuthError>> {
        Some(self.eval_sync(ctx))
    }
}

/// Synchronous API-key authentication helper for [`ApiKeyAuthenticator`].
impl ApiKeyAuthenticator {
    /// Verifies configured API keys synchronously in constant time.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Result<AuthPrincipal, AuthError>` - Verified principal or authentication error.
    #[inline]
    fn eval_sync(&self, ctx: &Context) -> Result<AuthPrincipal, AuthError> {
        let Self {
            header_name,
            entries,
            key_index,
        } = self;
        match request_header_back(ctx.get_request(), header_name) {
            None => Err(AuthError::MissingCredentials),
            Some(candidate) => {
                let candidate_bytes: &[u8] = candidate.trim().as_bytes();
                let matched_idx: Option<usize> = if entries.len() > API_KEY_INDEX_THRESHOLD {
                    let digest: [u8; 32] = JwtCodec::sha256(candidate_bytes);
                    key_index.get(&digest).copied()
                } else {
                    let mut found: Option<usize> = None;
                    for (idx, (secret, _, _)) in entries.iter().enumerate() {
                        if JwtCodec::constant_time_eq(candidate_bytes, secret) {
                            found = Some(idx);
                        }
                    }
                    found
                };
                match matched_idx {
                    Some(idx) => {
                        let (_, subject, roles): &(Vec<u8>, String, Vec<String>) = &entries[idx];
                        Ok(AuthPrincipal {
                            subject: subject.clone(),
                            roles: roles.clone(),
                            scheme: AuthScheme::ApiKey,
                            claims: None,
                        })
                    }
                    None => Err(AuthError::InvalidCredentials),
                }
            }
        }
    }
}

/// Default construction for [`BasicAuthenticator`].
impl Default for BasicAuthenticator {
    /// Constructs an empty [`BasicAuthenticator`].
    fn default() -> Self {
        Self::new()
    }
}

/// Inherent implementation of [`BasicAuthenticator`].
impl BasicAuthenticator {
    /// Creates an empty [`BasicAuthenticator`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty HTTP Basic authenticator.
    pub fn new() -> Self {
        Self {
            users: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
        }
    }

    /// Registers a Basic-auth user with `username`, `password`, and `roles`.
    ///
    /// # Arguments
    ///
    /// - `U` - Username string.
    /// - `P` - Password string.
    /// - `I` - Iterator of role names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated authenticator.
    pub fn with_user<U, P, I, R>(mut self, username: U, password: P, roles: I) -> Self
    where
        U: Into<String>,
        P: Into<String>,
        I: IntoIterator<Item = R>,
        R: Into<String>,
    {
        let Self { users } = &mut self;
        users.insert(
            username.into(),
            (
                password.into().into_bytes(),
                roles.into_iter().map(Into::into).collect(),
            ),
        );
        self
    }
}

/// Implements [`Authenticator`] for [`BasicAuthenticator`].
impl Authenticator for BasicAuthenticator {
    /// Authenticates `Authorization: Basic <base64>` using constant-time password checks.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `AuthFuture<'a>` - Future resolving to [`AuthPrincipal`] or [`AuthError`].
    fn authenticate<'a>(&'a self, ctx: &'a Context) -> AuthFuture<'a> {
        let result: Result<AuthPrincipal, AuthError> = self.eval_sync(ctx);
        Box::pin(async move { result })
    }

    /// Evaluates HTTP Basic authentication synchronously without `Box::pin` allocation.
    ///
    /// # Arguments
    ///
    /// - `&Self` - Shared reference to self.
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<Result<AuthPrincipal, AuthError>>` - Always `Some` with the verification result.
    #[inline]
    fn authenticate_sync(&self, ctx: &Context) -> Option<Result<AuthPrincipal, AuthError>> {
        Some(self.eval_sync(ctx))
    }
}

/// Synchronous HTTP Basic authentication helper for [`BasicAuthenticator`].
impl BasicAuthenticator {
    /// Verifies `Authorization: Basic <base64>` credentials synchronously.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Result<AuthPrincipal, AuthError>` - Verified principal or authentication error.
    #[inline]
    fn eval_sync(&self, ctx: &Context) -> Result<AuthPrincipal, AuthError> {
        let Self { users } = self;
        match request_header_back(ctx.get_request(), AUTHORIZATION) {
            None => Err(AuthError::MissingCredentials),
            Some(header) => match strip_auth_scheme(header, PREFIX_BASIC) {
                None => Err(AuthError::MissingCredentials),
                Some(encoded) => {
                    let trimmed_b64: &[u8] = encoded.trim_end_matches('=').as_bytes();
                    let decoded_len: usize = (trimmed_b64.len() * 3) / 4;
                    let mut stack_buf: [MaybeUninit<u8>; BASIC_STACK_CAP] =
                        [MaybeUninit::uninit(); BASIC_STACK_CAP];
                    let heap_buf: Vec<u8>;
                    let raw_opt: Option<&[u8]> = if decoded_len <= BASIC_STACK_CAP {
                        decode_base64_into_uninit(
                            trimmed_b64,
                            &BASE64_STD_DECODE_TABLE,
                            &mut stack_buf,
                        )
                        .map(|written: usize| {
                            // SAFETY: `decode_base64_into_uninit` initialized `0..written` bytes of `stack_buf`.
                            unsafe { RawCast::uninit_slice_assume_init(&stack_buf, written) }
                        })
                    } else if let Some(buf) = JwtCodec::base64_decode(encoded) {
                        heap_buf = buf;
                        Some(heap_buf.as_slice())
                    } else {
                        None
                    };
                    match raw_opt.and_then(|raw: &[u8]| from_utf8(raw).ok()) {
                        None => Err(AuthError::InvalidCredentials),
                        Some(decoded) => match decoded.split_once(':') {
                            None => Err(AuthError::InvalidCredentials),
                            Some((user, pass)) => match users.get(user) {
                                Some((expected_pass, roles))
                                    if JwtCodec::constant_time_eq(
                                        pass.as_bytes(),
                                        expected_pass,
                                    ) =>
                                {
                                    Ok(AuthPrincipal {
                                        subject: user.to_owned(),
                                        roles: roles.clone(),
                                        scheme: AuthScheme::Basic,
                                        claims: None,
                                    })
                                }
                                _ => Err(AuthError::InvalidCredentials),
                            },
                        },
                    }
                }
            },
        }
    }
}

/// Inherent implementation of [`CompositeAuthenticator`].
impl CompositeAuthenticator {
    /// Creates a [`CompositeAuthenticator`] chaining `chain` in priority order.
    ///
    /// # Arguments
    ///
    /// - `Vec<Arc<dyn Authenticator>>` - Ordered list of authenticators.
    ///
    /// # Returns
    ///
    /// - `Self` - Composite authenticator.
    pub fn new(chain: Vec<Arc<dyn Authenticator>>) -> Self {
        Self { chain }
    }
}

/// Implements [`Authenticator`] for [`CompositeAuthenticator`].
impl Authenticator for CompositeAuthenticator {
    /// Evaluates each authenticator in order, returning the first verified [`AuthPrincipal`].
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `AuthFuture<'a>` - Future resolving to the first matching [`AuthPrincipal`] or last non-missing error.
    fn authenticate<'a>(&'a self, ctx: &'a Context) -> AuthFuture<'a> {
        let Self { chain } = self;
        Box::pin(async move {
            let mut last_err: AuthError = AuthError::MissingCredentials;
            for auth in chain {
                let outcome: Result<AuthPrincipal, AuthError> =
                    if let Some(sync_res) = auth.authenticate_sync(ctx) {
                        sync_res
                    } else {
                        auth.authenticate(ctx).await
                    };
                match outcome {
                    Ok(principal) => return Ok(principal),
                    Err(AuthError::MissingCredentials) => {}
                    Err(err) => last_err = err,
                }
            }
            Err(last_err)
        })
    }

    /// Evaluates the authenticator chain synchronously when all visited inner authenticators support sync execution.
    ///
    /// # Arguments
    ///
    /// - `&Self` - Shared reference to self.
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<Result<AuthPrincipal, AuthError>>` - Synchronous outcome when no async authenticator is needed.
    #[inline]
    fn authenticate_sync(&self, ctx: &Context) -> Option<Result<AuthPrincipal, AuthError>> {
        let Self { chain } = self;
        let mut last_err: AuthError = AuthError::MissingCredentials;
        for auth in chain {
            match auth.authenticate_sync(ctx)? {
                Ok(principal) => return Some(Ok(principal)),
                Err(AuthError::MissingCredentials) => {}
                Err(err) => last_err = err,
            }
        }
        Some(Err(last_err))
    }
}

/// Default construction for [`AuthConfig`].
impl Default for AuthConfig {
    /// Constructs a default [`AuthConfig`] with Bearer realm challenge and no exempt paths.
    fn default() -> Self {
        Self {
            exempt_paths: Vec::new(),
            required_roles: Vec::new(),
            require_all_roles: false,
            www_authenticate: DEFAULT_WWW_AUTHENTICATE.to_owned(),
        }
    }
}

/// Inherent builders for [`AuthConfig`].
impl AuthConfig {
    /// Configures exact paths excluded from authentication checks.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exempt paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Configures roles required to access protected routes.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of required role names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_required_roles(roles.into_iter().map(Into::into).collect());
        self
    }
}

/// Inherent implementation of [`AuthPlugin`].
impl AuthPlugin {
    /// Compiles a standalone [`AuthPlugin`] instance from `config` and `authenticator`.
    ///
    /// # Arguments
    ///
    /// - `AuthConfig` - Path-exclusion and RBAC policy.
    /// - `Arc<dyn Authenticator>` - Pluggable authenticator implementation.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled auth plugin.
    pub(crate) fn new_plugin(config: AuthConfig, authenticator: Arc<dyn Authenticator>) -> Self {
        let has_exempt_paths: bool = !config.get_exempt_paths().is_empty();
        let has_required_roles: bool = !config.get_required_roles().is_empty();
        let (exempt_first_mask, has_root_exempt): ([u64; 4], bool) =
            build_exempt_mask(config.get_exempt_paths());
        let mut exempt_len_mask: u64 = 0;
        let mut exempt_min_len: usize = usize::MAX;
        let mut exempt_max_len: usize = 0;
        for path in config.get_exempt_paths() {
            let plen: usize = path.len();
            if plen < 64 {
                exempt_len_mask |= 1u64 << plen;
            }
            if plen < exempt_min_len {
                exempt_min_len = plen;
            }
            if plen > exempt_max_len {
                exempt_max_len = plen;
            }
        }
        let exempt_set: Option<HashSetXxHash3_64<String>> =
            if config.get_exempt_paths().len() > EXEMPT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in config.get_exempt_paths() {
                    set.insert(path.clone());
                }
                Some(set)
            } else {
                None
            };
        let mut resp_401: Response = Response::default();
        resp_401
            .set_status_code(HttpStatus::Unauthorized.code())
            .set_header(WWW_AUTHENTICATE, config.get_www_authenticate())
            .set_body(Vec::new());
        let prebuilt_401_wire: Vec<u8> = resp_401.build();
        let mut resp_403: Response = Response::default();
        resp_403
            .set_status_code(HttpStatus::Forbidden.code())
            .set_body(Vec::new());
        let prebuilt_403_wire: Vec<u8> = resp_403.build();
        Self {
            has_exempt_paths,
            has_required_roles,
            has_root_exempt,
            exempt_len_mask,
            exempt_min_len,
            exempt_max_len,
            exempt_first_mask,
            authenticator,
            exempt_set,
            prebuilt_401_wire,
            prebuilt_403_wire,
            config,
        }
    }

    /// Initializes the global [`AuthPlugin`] once with `config` and `authenticator`.
    ///
    /// # Arguments
    ///
    /// - `AuthConfig` - Path-exclusion and RBAC policy.
    /// - `Arc<dyn Authenticator>` - Pluggable authenticator implementation.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: AuthConfig, authenticator: Arc<dyn Authenticator>) -> &'static Self {
        AUTH_PLUGIN.get_or_init(|| Self::new_plugin(config, authenticator))
    }

    /// Returns the initialized global [`AuthPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        AUTH_PLUGIN.get()
    }

    /// Returns the active [`AuthConfig`].
    ///
    /// # Returns
    ///
    /// - `&AuthConfig` - Active authorization policy.
    #[inline(always)]
    pub fn get_config(&self) -> &AuthConfig {
        &self.config
    }

    /// Returns the active [`Arc<dyn Authenticator>`].
    ///
    /// # Returns
    ///
    /// - `&Arc<dyn Authenticator>` - Active authenticator.
    #[inline(always)]
    pub fn get_authenticator(&self) -> &Arc<dyn Authenticator> {
        &self.authenticator
    }

    /// Checks whether `path` is exempt from authentication without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is excluded from authentication.
    #[inline(always)]
    pub(crate) fn is_exempt_path(&self, path: &str) -> bool {
        let Self {
            config,
            exempt_set,
            exempt_first_mask,
            has_root_exempt,
            has_exempt_paths,
            exempt_len_mask,
            exempt_min_len,
            exempt_max_len,
            ..
        } = self;
        let path_len: usize = path.len();
        if !*has_exempt_paths
            || path_len < *exempt_min_len
            || path_len > *exempt_max_len
            || (path_len < 64 && ((*exempt_len_mask >> path_len) & 1) == 0)
            || !exempt_mask_may_match(path, exempt_first_mask, *has_root_exempt)
        {
            return false;
        }
        if let Some(set) = exempt_set {
            return set.contains(path);
        }
        let exempt: &[String] = config.get_exempt_paths().as_slice();
        let path_bytes: &[u8] = path.as_bytes();
        let path_len: usize = path_bytes.len();
        for item in exempt {
            let item_bytes: &[u8] = item.as_bytes();
            if item_bytes.len() == path_len && item_bytes == path_bytes {
                return true;
            }
        }
        false
    }

    /// Retrieves the verified [`AuthPrincipal`] previously stored in `ctx` by [`AuthHook`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<AuthPrincipal>` - Verified caller principal, if authenticated.
    pub fn principal(ctx: &Context) -> Option<AuthPrincipal> {
        find_attr_ref(ctx.get_attributes(), ATTR_AUTH_PRINCIPAL_MAP_KEY)
            .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<AuthPrincipal>().cloned())
    }

    /// Stores [`AuthPrincipal`] in `ctx`, reusing any unique existing `Arc` slot in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `AuthPrincipal` - Verified principal.
    #[inline(always)]
    pub(crate) fn put_principal(ctx: &mut Context, principal: AuthPrincipal) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_slot_mut(attrs, ATTR_AUTH_PRINCIPAL_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<AuthPrincipal>()
            {
                *existing = principal;
                return;
            }
            *slot = Arc::new(principal);
            return;
        }
        attrs.insert(ATTR_AUTH_PRINCIPAL_MAP_KEY.to_owned(), Arc::new(principal));
    }

    /// Checks whether `principal` satisfies the configured RBAC role requirements.
    ///
    /// # Arguments
    ///
    /// - `&AuthPrincipal` - Verified principal.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when authorized.
    #[inline(always)]
    pub fn is_authorized(&self, principal: &AuthPrincipal) -> bool {
        let Self {
            config,
            has_required_roles,
            ..
        } = self;
        if !*has_required_roles {
            return true;
        }
        let required: &Vec<String> = config.get_required_roles();
        if config.get_require_all_roles() {
            required
                .iter()
                .all(|role: &String| principal.has_role(role))
        } else {
            required
                .iter()
                .any(|role: &String| principal.has_role(role))
        }
    }

    /// Stashes a synchronous rejection category in `ctx` so `handle` sends the wire response without re-verifying.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `AuthRejectKind` - Rejection category (`401` or `403`).
    #[inline(always)]
    pub(crate) fn stash_reject(ctx: &mut Context, kind: AuthRejectKind) {
        let code: u8 = match kind {
            AuthRejectKind::Unauthorized => PENDING_AUTH_REJECT_401,
            AuthRejectKind::Forbidden => PENDING_AUTH_REJECT_403,
        };
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_ref(attrs, ATTR_AUTH_REJECT_MAP_KEY)
            && let Some(pending) = slot.downcast_ref::<PendingAuthReject>()
        {
            pending.kind.store(code, Ordering::Release);
            return;
        }
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_AUTH_REJECT_MAP_KEY.to_owned(),
            Arc::new(PendingAuthReject {
                kind: AtomicU8::new(code),
            }),
        );
    }

    /// Consumes a previously stashed synchronous rejection category from `ctx`, retaining the keep-alive slot.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<AuthRejectKind>` - Stashed rejection category when `try_handle_sync` already rejected.
    #[inline(always)]
    pub(crate) fn take_stashed_reject(ctx: &mut Context) -> Option<AuthRejectKind> {
        let slot: &ArcAnySendSync = find_attr_ref(ctx.get_attributes(), ATTR_AUTH_REJECT_MAP_KEY)?;
        let pending: &PendingAuthReject = slot.downcast_ref::<PendingAuthReject>()?;
        match pending
            .kind
            .swap(PENDING_AUTH_REJECT_NONE, Ordering::AcqRel)
        {
            PENDING_AUTH_REJECT_401 => Some(AuthRejectKind::Unauthorized),
            PENDING_AUTH_REJECT_403 => Some(AuthRejectKind::Forbidden),
            _ => None,
        }
    }

    /// Sends a `401` or `403` rejection using prebuilt wire bytes on HTTP/1.1 or framed response on HTTP/2/HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `AuthRejectKind` - Rejection status category (`401` or `403`).
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(
        &self,
        kind: AuthRejectKind,
        stream: &mut Stream,
        ctx: &mut Context,
    ) {
        let Self {
            config,
            prebuilt_401_wire,
            prebuilt_403_wire,
            ..
        } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match kind {
                AuthRejectKind::Forbidden => prebuilt_403_wire,
                AuthRejectKind::Unauthorized => prebuilt_401_wire,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        match kind {
            AuthRejectKind::Forbidden => {
                resp.set_status_code(HttpStatus::Forbidden.code())
                    .set_body(Vec::new());
            }
            AuthRejectKind::Unauthorized => {
                resp.set_status_code(HttpStatus::Unauthorized.code())
                    .set_header(WWW_AUTHENTICATE, config.get_www_authenticate())
                    .set_body(Vec::new());
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Inherent hook execution helpers for [`AuthHook`].
impl AuthHook {
    /// Executes synchronous authentication against a specific [`AuthPlugin`] instance.
    ///
    /// # Arguments
    ///
    /// - `&AuthPlugin` - Target auth plugin.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted synchronously, or `None` for rejection/async auth.
    #[inline(always)]
    pub(crate) fn try_handle_sync_with(plugin: &AuthPlugin, ctx: &mut Context) -> Option<Status> {
        if plugin.is_exempt_path(ctx.get_request().get_path()) {
            return Some(Status::Continue);
        }
        let sync_res: Result<AuthPrincipal, AuthError> =
            plugin.get_authenticator().authenticate_sync(ctx)?;
        match sync_res {
            Ok(principal) => {
                if !plugin.is_authorized(&principal) {
                    AuthPlugin::stash_reject(ctx, AuthRejectKind::Forbidden);
                    return None;
                }
                AuthPlugin::put_principal(ctx, principal);
                Some(Status::Continue)
            }
            Err(AuthError::Forbidden) => {
                AuthPlugin::stash_reject(ctx, AuthRejectKind::Forbidden);
                None
            }
            Err(_) => {
                AuthPlugin::stash_reject(ctx, AuthRejectKind::Unauthorized);
                None
            }
        }
    }

    /// Executes async authentication against a specific [`AuthPlugin`] instance.
    ///
    /// # Arguments
    ///
    /// - `&AuthPlugin` - Target auth plugin.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when exempt/authorized; `Status::Reject` on `401`/`403`.
    pub(crate) async fn handle_with(
        plugin: &AuthPlugin,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if let Some(reject_kind) = AuthPlugin::take_stashed_reject(ctx) {
            plugin.send_reject(reject_kind, stream, ctx).await;
            return Status::Reject;
        }
        let path: &str = ctx.get_request().get_path();
        if plugin.is_exempt_path(path) {
            return Status::Continue;
        }
        let auth_result: Result<AuthPrincipal, AuthError> =
            if let Some(sync_res) = plugin.get_authenticator().authenticate_sync(ctx) {
                sync_res
            } else {
                plugin.get_authenticator().authenticate(ctx).await
            };
        match auth_result {
            Ok(principal) => {
                if !plugin.is_authorized(&principal) {
                    plugin
                        .send_reject(AuthRejectKind::Forbidden, stream, ctx)
                        .await;
                    return Status::Reject;
                }
                AuthPlugin::put_principal(ctx, principal);
                Status::Continue
            }
            Err(AuthError::Forbidden) => {
                plugin
                    .send_reject(AuthRejectKind::Forbidden, stream, ctx)
                    .await;
                Status::Reject
            }
            Err(_) => {
                plugin
                    .send_reject(AuthRejectKind::Unauthorized, stream, ctx)
                    .await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`AuthHook`].
impl ServerHook for AuthHook {
    /// Constructs a per-request [`AuthHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously authenticates unconfigured, exempt, and sync-authenticated authorized requests without async futures.
    ///
    /// Stashes synchronous `401`/`403` rejections in `ctx` before returning `None` so [`AuthHook::handle`]
    /// transmits the prebuilt wire immediately without repeating JWT or credential verification.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted synchronously, or `None` for rejection/async auth.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = AuthPlugin::get() else {
            return Some(Status::Continue);
        };
        Self::try_handle_sync_with(plugin, ctx)
    }

    /// Authenticates protected requests, verifies required roles, and attaches [`AuthPrincipal`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when unconfigured, exempt, or authorized; `Status::Reject` on `401`/`403`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = AuthPlugin::get() else {
            return Status::Continue;
        };
        Self::handle_with(plugin, stream, ctx).await
    }
}
