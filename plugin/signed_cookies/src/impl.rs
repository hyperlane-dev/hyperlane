use super::*;

/// Implements [`Display`] for [`SignedCookiesError`].
impl Display for SignedCookiesError {
    /// Formats a human-readable description of this signed-cookies error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKeyRing => formatter.write_str(ERR_EMPTY_KEY_RING),
            Self::DuplicateKeyId(kid) => write!(formatter, "{ERR_DUPLICATE_KEY_ID}{kid}"),
            Self::InvalidKeyId(kid) => write!(formatter, "{ERR_INVALID_KEY_ID}{kid}"),
            Self::WeakSecretKey(kid) => write!(formatter, "{ERR_WEAK_SECRET_KEY}{kid}"),
            Self::ActiveKeyNotFound(kid) => write!(formatter, "{ERR_ACTIVE_KEY_NOT_FOUND}{kid}"),
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidCookieName(name) => write!(formatter, "{ERR_INVALID_COOKIE_NAME}{name}"),
            Self::InvalidCookieValue => formatter.write_str(ERR_INVALID_COOKIE_VALUE),
            Self::PrefixInvariantViolation(name) => {
                write!(formatter, "{ERR_PREFIX_INVARIANT}{name}")
            }
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`SignedCookiesError`].
impl Error for SignedCookiesError {}

/// Helper methods for [`CookieVerifyStatus`].
impl CookieVerifyStatus {
    /// Returns the stable machine-readable snake-case status label.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Machine-readable status string.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Valid => STATUS_VALID,
            Self::ValidNeedsRotation => STATUS_VALID_NEEDS_ROTATION,
            Self::Tampered => STATUS_TAMPERED,
            Self::Expired => STATUS_EXPIRED,
            Self::UnknownKey => STATUS_UNKNOWN_KEY,
            Self::Malformed => STATUS_MALFORMED,
        }
    }
}

/// Streaming pure-Rust FIPS 180-4 SHA-256 state methods.
impl Sha256State {
    /// Creates a fresh SHA-256 state initialized with FIPS 180-4 IV words.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized SHA-256 state.
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// Creates a SHA-256 state starting from a precomputed midstate after `absorbed_bytes`.
    ///
    /// # Arguments
    ///
    /// - `[u32; 8]` - Precomputed SHA-256 state words.
    /// - `u64` - Total bytes already absorbed into `midstate`.
    ///
    /// # Returns
    ///
    /// - `Self` - Streaming SHA-256 state seeded at `midstate`.
    #[inline(always)]
    pub(crate) fn from_midstate(midstate: [u32; 8], absorbed_bytes: u64) -> Self {
        Self {
            state: midstate,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: absorbed_bytes,
        }
    }

    /// Absorbs `data` into the SHA-256 compression state.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        let Self {
            state,
            buf,
            buf_len,
            total_bytes,
        } = self;
        *total_bytes = total_bytes.wrapping_add(data.len() as u64);
        let mut offset: usize = 0;
        if *buf_len > 0 {
            let need: usize = 64 - *buf_len;
            if data.len() < need {
                buf[*buf_len..*buf_len + data.len()].copy_from_slice(data);
                *buf_len += data.len();
                return;
            }
            buf[*buf_len..64].copy_from_slice(&data[..need]);
            sha256_compress(state, buf);
            *buf_len = 0;
            offset = need;
        }
        while offset + 64 <= data.len() {
            let mut block: [u8; 64] = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            sha256_compress(state, &block);
            offset += 64;
        }
        if offset < data.len() {
            let rem: usize = data.len() - offset;
            buf[..rem].copy_from_slice(&data[offset..]);
            *buf_len = rem;
        }
    }

    /// Appends FIPS 180-4 padding and bit length, returning the 32-byte digest.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - Final 256-bit SHA-256 digest.
    #[cfg(test)]
    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        sha256_state_to_bytes(&self.finalize_words())
    }

    /// Appends FIPS 180-4 padding and bit length, returning the 8 big-endian state words.
    ///
    /// # Returns
    ///
    /// - `[u32; 8]` - Final 256-bit SHA-256 state words.
    #[inline]
    pub(crate) fn finalize_words(mut self) -> [u32; 8] {
        let Self {
            state,
            buf,
            buf_len,
            total_bytes,
        } = &mut self;
        let bit_len: u64 = total_bytes.wrapping_mul(8);
        buf[*buf_len] = 0x80;
        *buf_len += 1;
        if *buf_len > 56 {
            buf[*buf_len..64].fill(0);
            sha256_compress(state, buf);
            buf.fill(0);
        } else {
            buf[*buf_len..56].fill(0);
        }
        buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(state, buf);
        *state
    }
}

/// Precomputed HMAC-SHA256 signing methods for [`CompiledSigningKey`].
impl CompiledSigningKey {
    /// Computes the HMAC-SHA256 tag over the canonical signed cookie input (`v1.<kid>.<ts>.<name>=<value>`).
    ///
    /// Binding the cookie name inside the MAC prevents cross-cookie substitution attacks.
    ///
    /// # Arguments
    ///
    /// - `&str` - ASCII decimal issuance timestamp (`ts`).
    /// - `&str` - Cookie name.
    /// - `&str` - Plain cookie value.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub(crate) fn compute_cookie_mac(&self, ts_str: &str, name: &str, value: &str) -> [u8; 32] {
        let Self {
            prefix_bytes,
            ipad_state,
            opad_state,
            ..
        } = self;
        let pfx: &[u8] = prefix_bytes.as_ref();
        let ts_b: &[u8] = ts_str.as_bytes();
        let name_b: &[u8] = name.as_bytes();
        let val_b: &[u8] = value.as_bytes();
        let msg_len: usize = pfx.len() + ts_b.len() + 1 + name_b.len() + 1 + val_b.len();
        if msg_len <= STACK_HMAC_MAX_MSG_LEN {
            let mut buf: [u8; 128] = [0u8; 128];
            let mut pos: usize = 0;
            unsafe {
                let dst: *mut u8 = buf.as_mut_ptr();
                copy_nonoverlapping(pfx.as_ptr(), dst, pfx.len());
                pos += pfx.len();
                copy_nonoverlapping(ts_b.as_ptr(), dst.add(pos), ts_b.len());
                pos += ts_b.len();
                *dst.add(pos) = b'.';
                pos += 1;
                copy_nonoverlapping(name_b.as_ptr(), dst.add(pos), name_b.len());
                pos += name_b.len();
                *dst.add(pos) = b'=';
                pos += 1;
                copy_nonoverlapping(val_b.as_ptr(), dst.add(pos), val_b.len());
                pos += val_b.len();
                *dst.add(pos) = 0x80;
            }
            let bit_len: [u8; 8] = ((64u64 + msg_len as u64) * 8).to_be_bytes();
            let mut state: [u32; 8] = *ipad_state;
            if msg_len <= 55 {
                buf[56..64].copy_from_slice(&bit_len);
                let block0: &[u8; 64] = unsafe { &*buf.as_ptr().cast::<[u8; 64]>() };
                sha256_compress(&mut state, block0);
            } else {
                buf[120..128].copy_from_slice(&bit_len);
                let block0: &[u8; 64] = unsafe { &*buf.as_ptr().cast::<[u8; 64]>() };
                let block1: &[u8; 64] = unsafe { &*buf.as_ptr().add(64).cast::<[u8; 64]>() };
                sha256_compress(&mut state, block0);
                sha256_compress(&mut state, block1);
            }
            return hmac_outer_finalize_words(*opad_state, &state);
        }
        let mut inner: Sha256State = Sha256State::from_midstate(*ipad_state, 64);
        inner.update(pfx);
        inner.update(ts_b);
        inner.update(b".");
        inner.update(name_b);
        inner.update(b"=");
        inner.update(val_b);
        let inner_words: [u32; 8] = inner.finalize_words();
        hmac_outer_finalize_words(*opad_state, &inner_words)
    }
}

/// Constructors and fluent builders for [`SigningKeyConfig`].
impl SigningKeyConfig {
    /// Creates a signing key configuration from `kid` and raw `secret` bytes.
    ///
    /// # Arguments
    ///
    /// - `K` - Key identifier (`[A-Za-z0-9_-]`, `1..=32` bytes).
    /// - `S` - Secret key material (at least [`MIN_SECRET_KEY_BYTES`] bytes).
    ///
    /// # Returns
    ///
    /// - `Self` - Signing key configuration with no per-key max-age override.
    pub fn from_secret<K, S>(kid: K, secret: S) -> Self
    where
        K: Into<String>,
        S: Into<Vec<u8>>,
    {
        Self {
            kid: kid.into(),
            secret: secret.into(),
            max_age_secs: None,
        }
    }

    /// Sets an optional per-key maximum signature age in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum accepted age in seconds for cookies signed by this key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated key configuration.
    pub fn with_max_age_secs(mut self, secs: u64) -> Self {
        self.set_max_age_secs(Some(secs));
        self
    }
}

/// Default configuration for [`SignedCookiesConfig`].
impl Default for SignedCookiesConfig {
    /// Creates an empty [`SignedCookiesConfig`] with secure RFC 6265bis defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration (keys must be added before building an engine).
    fn default() -> Self {
        Self {
            mode: SignedCookiesMode::Enforce,
            tamper_policy: TamperPolicy::StripTampered,
            scope: CookieScope::All,
            prefix_enforcement: PrefixEnforcement::Validate,
            active_kid: String::new(),
            keys: Vec::new(),
            max_age_secs: None,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            unwrap_verified_cookies: true,
            auto_rotate_on_response: true,
            forward_headers: false,
            rotation_cookie_attributes: DEFAULT_ROTATION_COOKIE_ATTRS.to_owned(),
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`SignedCookiesConfig`].
impl SignedCookiesConfig {
    /// Creates a [`SignedCookiesConfig`] initialized with a single active signing key.
    ///
    /// # Arguments
    ///
    /// - `K` - Active signing key identifier (`kid`).
    /// - `S` - Active HMAC-SHA256 secret key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration ready for optional verification keys and policy customization.
    pub fn with_active_key<K, S>(kid: K, secret: S) -> Self
    where
        K: Into<String>,
        S: Into<Vec<u8>>,
    {
        let active_kid: String = kid.into();
        let key: SigningKeyConfig = SigningKeyConfig::from_secret(active_kid.clone(), secret);
        let mut cfg: Self = Self::default();
        cfg.set_active_kid(active_kid);
        cfg.set_keys(vec![key]);
        cfg
    }

    /// Adds a retired or secondary verification key to support zero-downtime key rotation.
    ///
    /// # Arguments
    ///
    /// - `SigningKeyConfig` - Additional verification key entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_verification_key(mut self, key: SigningKeyConfig) -> Self {
        self.get_mut_keys().push(key);
        self
    }

    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `SignedCookiesMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: SignedCookiesMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the handling policy applied when governed cookies fail verification.
    ///
    /// # Arguments
    ///
    /// - `TamperPolicy` - Desired tamper handling policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tamper_policy(mut self, policy: TamperPolicy) -> Self {
        self.set_tamper_policy(policy);
        self
    }

    /// Sets the cookie selection scope (`All`, `AllowList`, `DenyList`, or `Prefixes`).
    ///
    /// # Arguments
    ///
    /// - `CookieScope` - Cookie governance scope.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_scope(mut self, scope: CookieScope) -> Self {
        self.set_scope(scope);
        self
    }

    /// Sets the RFC 6265bis `__Host-` / `__Secure-` prefix invariant enforcement policy.
    ///
    /// # Arguments
    ///
    /// - `PrefixEnforcement` - Desired prefix enforcement policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_enforcement(mut self, enforcement: PrefixEnforcement) -> Self {
        self.set_prefix_enforcement(enforcement);
        self
    }

    /// Sets the optional global maximum signature age in seconds.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Maximum age in seconds, or `None` to disable expiration checks.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_age_secs(mut self, max_age_secs: Option<u64>) -> Self {
        self.set_max_age_secs(max_age_secs);
        self
    }

    /// Sets the clock-skew leeway in seconds applied during timestamp verification.
    ///
    /// # Arguments
    ///
    /// - `u64` - Clock-skew tolerance in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_clock_skew_secs(mut self, secs: u64) -> Self {
        self.set_clock_skew_secs(secs);
        self
    }

    /// Controls whether verified governed cookies are unwrapped into plain values in the forwarded `Cookie` header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to replace signed envelopes with plain verified values for downstream handlers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_unwrap_verified_cookies(mut self, unwrap: bool) -> Self {
        self.set_unwrap_verified_cookies(unwrap);
        self
    }

    /// Controls whether cookies verified under a retired key are transparently re-signed on the response.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable transparent response key rotation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_auto_rotate_on_response(mut self, rotate: bool) -> Self {
        self.set_auto_rotate_on_response(rotate);
        self
    }

    /// Controls whether `X-Signed-Cookies-Verified` and `X-Signed-Cookies-Rotated` headers are forwarded.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to forward diagnostic verification headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_forward_headers(mut self, forward: bool) -> Self {
        self.set_forward_headers(forward);
        self
    }

    /// Sets the default `Set-Cookie` attributes applied when re-signing a rotated cookie on the response.
    ///
    /// # Arguments
    ///
    /// - `A` - Semicolon-separated attribute string (e.g. `"Path=/; Secure; HttpOnly; SameSite=Lax"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rotation_cookie_attributes<A>(mut self, attrs: A) -> Self
    where
        A: Into<String>,
    {
        self.set_rotation_cookie_attributes(attrs.into());
        self
    }

    /// Adds an exact request path bypassed without cookie verification or signing.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path beginning with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exclude_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exclude_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded request path prefix bypassed without cookie verification or signing.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix beginning with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exclude_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exclude_prefixes().push(prefix.into());
        self
    }
}

/// Helper accessors on [`SignedCookiesReport`].
impl SignedCookiesReport {
    /// Looks up a verified plain cookie value by exact `name`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cookie name to look up.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Verified plain cookie value, or `None` if absent or rejected.
    #[inline]
    pub fn verified_value(&self, name: &str) -> Option<&str> {
        self.get_verified()
            .iter()
            .find(|item: &&VerifiedCookie| item.get_name().as_str() == name)
            .map(|item: &VerifiedCookie| item.get_value().as_str())
    }
}

/// Core signing, verification, key-rotation, and middleware execution methods for [`SignedCookiesEngine`].
impl SignedCookiesEngine {
    /// Compiles and validates a [`SignedCookiesConfig`] into an immutable [`SignedCookiesEngine`].
    ///
    /// # Arguments
    ///
    /// - `SignedCookiesConfig` - Declarative signed-cookies configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SignedCookiesError>` - Compiled engine or configuration validation error.
    pub fn new(config: SignedCookiesConfig) -> Result<Self, SignedCookiesError> {
        let SignedCookiesConfig {
            mode,
            tamper_policy,
            scope,
            prefix_enforcement,
            active_kid,
            keys,
            max_age_secs,
            clock_skew_secs,
            unwrap_verified_cookies,
            auto_rotate_on_response,
            forward_headers,
            rotation_cookie_attributes,
            exclude_paths: raw_exclude_paths,
            exclude_prefixes: raw_exclude_prefixes,
        } = config;
        if keys.is_empty() {
            return Err(SignedCookiesError::EmptyKeyRing);
        }
        let mut compiled_keys: Vec<CompiledSigningKey> = Vec::with_capacity(keys.len());
        let mut seen_kids: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for key_cfg in keys {
            let SigningKeyConfig {
                kid,
                secret,
                max_age_secs: key_max_age_secs,
            } = key_cfg;
            if !is_valid_kid(kid.as_str()) {
                return Err(SignedCookiesError::InvalidKeyId(kid));
            }
            if secret.len() < MIN_SECRET_KEY_BYTES {
                return Err(SignedCookiesError::WeakSecretKey(kid));
            }
            if seen_kids.contains_key(kid.as_str()) {
                return Err(SignedCookiesError::DuplicateKeyId(kid));
            }
            let idx: usize = compiled_keys.len();
            seen_kids.insert(kid.clone(), idx);
            compiled_keys.push(compile_signing_key(kid, &secret, key_max_age_secs));
        }
        let Some(&active_index) = seen_kids.get(active_kid.as_str()) else {
            return Err(SignedCookiesError::ActiveKeyNotFound(active_kid));
        };
        let mut exclude_paths: Vec<String> = Vec::with_capacity(raw_exclude_paths.len());
        let mut has_root_exclude_exact: bool = false;
        let mut exclude_exact_len_mask: u64 = 0;
        let mut exclude_exact_byte1_mask: [u64; 4] = [0u64; 4];
        for raw_path in raw_exclude_paths {
            if !raw_path.starts_with('/') {
                return Err(SignedCookiesError::InvalidPath(raw_path));
            }
            let pb: &[u8] = raw_path.as_bytes();
            if pb.len() == 1 {
                has_root_exclude_exact = true;
            } else {
                exclude_exact_len_mask |= length_mask_bit(pb.len());
                let b1: usize = usize::from(pb[1]);
                exclude_exact_byte1_mask[b1 >> 6] |= 1u64 << (b1 & 63);
                exclude_paths.push(raw_path);
            }
        }
        let (exclude_paths_small, exclude_paths_set): (
            Box<[String]>,
            Option<HashSetXxHash3_64<Box<str>>>,
        ) = if exclude_paths.len() <= LINEAR_FILTER_LIMIT {
            (exclude_paths.into_boxed_slice(), None)
        } else {
            let mut set: HashSetXxHash3_64<Box<str>> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in exclude_paths {
                let _: bool = set.insert(p.into_boxed_str());
            }
            (Box::from([]), Some(set))
        };
        let mut exclude_prefixes: Vec<String> = Vec::with_capacity(raw_exclude_prefixes.len());
        let mut min_exclude_prefix_len: usize = usize::MAX;
        let mut exclude_prefix_byte1_mask: [u64; 4] = [0u64; 4];
        let mut has_root_exclude_prefix: bool = false;
        for raw_prefix in raw_exclude_prefixes {
            let norm: String = normalize_route_prefix(&raw_prefix)?;
            let pb: &[u8] = norm.as_bytes();
            if norm == ROOT_PATH_STR {
                has_root_exclude_prefix = true;
            } else {
                if pb.len() < min_exclude_prefix_len {
                    min_exclude_prefix_len = pb.len();
                }
                let b1: usize = usize::from(pb[1]);
                exclude_prefix_byte1_mask[b1 >> 6] |= 1u64 << (b1 & 63);
            }
            exclude_prefixes.push(norm);
        }
        let has_exclusions: bool = has_root_exclude_exact
            || !exclude_paths_small.is_empty()
            || exclude_paths_set.is_some()
            || !exclude_prefixes.is_empty();
        let mut scope_first_mask: [u64; 4] = [0u64; 4];
        let mut scope_len_mask: u64 = 0;
        let mut scope_min_len: usize = usize::MAX;
        let mut scope_set: Option<HashSetXxHash3_64<Box<str>>> = None;
        match &scope {
            CookieScope::All => {}
            CookieScope::AllowList(items) | CookieScope::DenyList(items) => {
                for item in items {
                    let ib: &[u8] = item.as_bytes();
                    if !ib.is_empty() {
                        let b0: usize = usize::from(ib[0]);
                        scope_first_mask[b0 >> 6] |= 1u64 << (b0 & 63);
                        scope_len_mask |= length_mask_bit(ib.len());
                    }
                }
                if items.len() > LINEAR_FILTER_LIMIT {
                    let mut set: HashSetXxHash3_64<Box<str>> =
                        HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                    for item in items {
                        let _: bool = set.insert(item.clone().into_boxed_str());
                    }
                    scope_set = Some(set);
                }
            }
            CookieScope::Prefixes(prefixes) => {
                for prefix in prefixes {
                    let pb: &[u8] = prefix.as_bytes();
                    if pb.is_empty() {
                        scope_min_len = 0;
                    } else {
                        if pb.len() < scope_min_len {
                            scope_min_len = pb.len();
                        }
                        let b0: usize = usize::from(pb[0]);
                        scope_first_mask[b0 >> 6] |= 1u64 << (b0 & 63);
                    }
                }
            }
        }
        let rotation_cookie_attrs_prefixed: Box<str> = if rotation_cookie_attributes.is_empty() {
            Box::from("")
        } else {
            let mut buf: String =
                String::with_capacity(COOKIE_PAIR_SEP.len() + rotation_cookie_attributes.len());
            buf.push_str(COOKIE_PAIR_SEP);
            buf.push_str(rotation_cookie_attributes.as_str());
            buf.into_boxed_str()
        };
        let key_index_map: Option<HashMapXxHash3_64<String, usize>> =
            if compiled_keys.len() > KEY_MAP_THRESHOLD {
                Some(seen_kids)
            } else {
                None
            };
        let telemetry: Box<[SignedCookiesTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| SignedCookiesTelemetryStripe::default()));
        let inner: SignedCookiesEngineInner = SignedCookiesEngineInner {
            mode,
            tamper_policy,
            scope,
            scope_first_mask,
            scope_len_mask,
            scope_min_len,
            scope_set,
            prefix_enforcement,
            active_index,
            keys: compiled_keys.into_boxed_slice(),
            key_index_map,
            max_age_secs,
            clock_skew_secs,
            unwrap_verified_cookies,
            auto_rotate_on_response,
            forward_headers,
            rotation_cookie_attrs_prefixed,
            has_exclusions,
            has_root_exclude_exact,
            exclude_exact_len_mask,
            exclude_exact_byte1_mask,
            exclude_paths: exclude_paths_small,
            exclude_paths_set,
            exclude_prefixes: exclude_prefixes.into_boxed_slice(),
            min_exclude_prefix_len,
            exclude_prefix_byte1_mask,
            has_root_exclude_prefix,
            telemetry,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Borrows the shared compiled engine inner state.
    ///
    /// # Returns
    ///
    /// - `&SignedCookiesEngineInner` - Immutable compiled state.
    #[inline(always)]
    fn inner_ref(&self) -> &SignedCookiesEngineInner {
        let Self { inner } = self;
        inner.as_ref()
    }

    /// Reports whether `path` is excluded from signed-cookie verification and signing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` matches an exact excluded path or segment-bounded prefix.
    #[inline]
    pub fn is_path_excluded(&self, path: &str) -> bool {
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        if !inner.has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let len: usize = pb.len();
        if len <= 1 {
            if inner.has_root_exclude_exact || inner.has_root_exclude_prefix {
                return true;
            }
            return false;
        }
        let b1: usize = usize::from(pb[1]);
        let b1_bit: u64 = 1u64 << (b1 & 63);
        if (inner.exclude_exact_len_mask & length_mask_bit(len)) != 0
            && (inner.exclude_exact_byte1_mask[b1 >> 6] & b1_bit) != 0
        {
            if let Some(ref set) = inner.exclude_paths_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exempt in inner.exclude_paths.iter() {
                    if exempt.as_str() == path {
                        return true;
                    }
                }
            }
        }
        if inner.exclude_prefixes.is_empty() {
            return false;
        }
        if !inner.has_root_exclude_prefix
            && (len < inner.min_exclude_prefix_len
                || (inner.exclude_prefix_byte1_mask[b1 >> 6] & b1_bit) == 0)
        {
            return false;
        }
        inner
            .exclude_prefixes
            .iter()
            .any(|prefix: &String| matches_segment_prefix(path, prefix.as_str()))
    }

    /// Reports whether `cookie_name` is governed by the configured [`CookieScope`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Cookie name to test.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `cookie_name` must be signed and verified.
    #[inline]
    pub fn is_cookie_governed(&self, cookie_name: &str) -> bool {
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        match &inner.scope {
            CookieScope::All => true,
            CookieScope::AllowList(allowed) => {
                let nb: &[u8] = cookie_name.as_bytes();
                if nb.is_empty() || (inner.scope_len_mask & length_mask_bit(nb.len())) == 0 {
                    return false;
                }
                let b0: usize = usize::from(nb[0]);
                if (inner.scope_first_mask[b0 >> 6] & (1u64 << (b0 & 63))) == 0 {
                    return false;
                }
                if let Some(ref set) = inner.scope_set {
                    return set.contains(cookie_name);
                }
                allowed
                    .iter()
                    .any(|item: &String| item.as_str() == cookie_name)
            }
            CookieScope::DenyList(denied) => {
                let nb: &[u8] = cookie_name.as_bytes();
                if nb.is_empty() || (inner.scope_len_mask & length_mask_bit(nb.len())) == 0 {
                    return true;
                }
                let b0: usize = usize::from(nb[0]);
                if (inner.scope_first_mask[b0 >> 6] & (1u64 << (b0 & 63))) == 0 {
                    return true;
                }
                if let Some(ref set) = inner.scope_set {
                    return !set.contains(cookie_name);
                }
                !denied
                    .iter()
                    .any(|item: &String| item.as_str() == cookie_name)
            }
            CookieScope::Prefixes(prefixes) => {
                if inner.scope_min_len == 0 {
                    return true;
                }
                let nb: &[u8] = cookie_name.as_bytes();
                if nb.len() < inner.scope_min_len {
                    return false;
                }
                let b0: usize = usize::from(nb[0]);
                if (inner.scope_first_mask[b0 >> 6] & (1u64 << (b0 & 63))) == 0 {
                    return false;
                }
                prefixes
                    .iter()
                    .any(|prefix: &String| cookie_name.starts_with(prefix.as_str()))
            }
        }
    }

    /// Looks up a compiled key and its key-ring index by `kid`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Key identifier extracted from a signed envelope.
    ///
    /// # Returns
    ///
    /// - `Option<(usize, &CompiledSigningKey)>` - Key index and compiled midstate key, or `None`.
    #[inline(always)]
    fn find_key(&self, kid: &str) -> Option<(usize, &CompiledSigningKey)> {
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        if let Some(ref map) = inner.key_index_map {
            let idx: usize = *map.get(kid)?;
            return Some((idx, &inner.keys[idx]));
        }
        for (idx, key) in inner.keys.iter().enumerate() {
            if key.kid.as_str() == kid {
                return Some((idx, key));
            }
        }
        None
    }

    /// Signs a cookie `(name, value)` with the active key at the current Unix timestamp.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid RFC 6265 cookie name.
    /// - `&str` - Valid RFC 6265 cookie value.
    ///
    /// # Returns
    ///
    /// - `Result<String, SignedCookiesError>` - Signed envelope `v1.<kid>.<ts>.<value>.<sig>`.
    #[inline]
    pub fn sign_cookie_value(&self, name: &str, value: &str) -> Result<String, SignedCookiesError> {
        self.sign_cookie_value_at(name, value, current_unix_secs())
    }

    /// Signs a cookie `(name, value)` with the active key at an explicit Unix timestamp.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid RFC 6265 cookie name.
    /// - `&str` - Valid RFC 6265 cookie value.
    /// - `u64` - Issuance Unix epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<String, SignedCookiesError>` - Signed envelope `v1.<kid>.<ts>.<value>.<sig>`.
    pub fn sign_cookie_value_at(
        &self,
        name: &str,
        value: &str,
        now_unix: u64,
    ) -> Result<String, SignedCookiesError> {
        if !is_valid_cookie_name(name) {
            return Err(SignedCookiesError::InvalidCookieName(name.to_owned()));
        }
        if !is_valid_cookie_value(value) {
            return Err(SignedCookiesError::InvalidCookieValue);
        }
        Ok(self.sign_verified_cookie_unchecked(name, value, now_unix))
    }

    /// Formats a signed cookie envelope for an already-validated `(name, value)` pair at `now_unix`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid RFC 6265 cookie name.
    /// - `&str` - Valid RFC 6265 cookie value.
    /// - `u64` - Issuance Unix epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `String` - Signed envelope `v1.<kid>.<ts>.<value>.<sig>`.
    fn sign_verified_cookie_unchecked(&self, name: &str, value: &str, now_unix: u64) -> String {
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        let active_key: &CompiledSigningKey = &inner.keys[inner.active_index];
        let mut ts_buf: [u8; 20] = [0u8; 20];
        let ts_str: &str = format_u64_stack(now_unix, &mut ts_buf);
        let mac: [u8; 32] = active_key.compute_cookie_mac(ts_str, name, value);
        let mut sig_buf: [MaybeUninit<u8>; HMAC_B64URL_LEN] =
            [const { MaybeUninit::uninit() }; HMAC_B64URL_LEN];
        let sig_str: &str = base64url_encode_32_into(&mac, &mut sig_buf);
        // SAFETY: `prefix_bytes` was constructed from valid ASCII `"v1.<kid>."`.
        let pfx_str: &str = unsafe { from_utf8_unchecked(&active_key.prefix_bytes) };
        let total_len: usize = pfx_str.len() + ts_str.len() + 1 + value.len() + 1 + HMAC_B64URL_LEN;
        let mut out: String = String::with_capacity(total_len);
        out.push_str(pfx_str);
        out.push_str(ts_str);
        out.push('.');
        out.push_str(value);
        out.push('.');
        out.push_str(sig_str);
        out
    }

    /// Verifies a signed cookie `(name, signed_value)` at the current Unix timestamp.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cookie name.
    /// - `&str` - Signed cookie envelope `v1.<kid>.<ts>.<value>.<sig>`.
    ///
    /// # Returns
    ///
    /// - `CookieVerifyResult` - Verified cookie payload and metadata, or failure status.
    #[inline]
    pub fn verify_cookie_value(&self, name: &str, signed_value: &str) -> CookieVerifyResult {
        self.verify_cookie_value_at(name, signed_value, current_unix_secs())
    }

    /// Verifies a signed cookie `(name, signed_value)` at an explicit Unix timestamp.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cookie name.
    /// - `&str` - Signed cookie envelope `v1.<kid>.<ts>.<value>.<sig>`.
    /// - `u64` - Reference Unix epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `CookieVerifyResult` - Verified cookie payload and metadata, or failure status.
    pub fn verify_cookie_value_at(
        &self,
        name: &str,
        signed_value: &str,
        now_unix: u64,
    ) -> CookieVerifyResult {
        let (kid, plain_value, issued_at, rotation_needed): (&str, &str, u64, bool) =
            self.verify_cookie_slice_at(name, signed_value, now_unix)?;
        Ok(VerifiedCookie {
            name: name.to_owned(),
            value: plain_value.to_owned(),
            kid: kid.to_owned(),
            issued_at,
            rotation_needed,
        })
    }

    /// Verifies a signed cookie `(name, signed_value)` at an explicit Unix timestamp, returning borrowed slices.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cookie name.
    /// - `&'a str` - Signed cookie envelope `v1.<kid>.<ts>.<value>.<sig>`.
    /// - `u64` - Reference Unix epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<(&'a str, &'a str, u64, bool), CookieVerifyStatus>` - `(kid, plain_value, issued_at, rotation_needed)` or failure status.
    fn verify_cookie_slice_at<'a>(
        &self,
        name: &str,
        signed_value: &'a str,
        now_unix: u64,
    ) -> Result<(&'a str, &'a str, u64, bool), CookieVerifyStatus> {
        let Some((kid, ts_str, issued_at, plain_value, sig_b64url)) =
            parse_signed_envelope(signed_value)
        else {
            return Err(CookieVerifyStatus::Malformed);
        };
        let Some((key_idx, key)) = self.find_key(kid) else {
            return Err(CookieVerifyStatus::UnknownKey);
        };
        let expected_mac: [u8; 32] = key.compute_cookie_mac(ts_str, name, plain_value);
        let mut expected_buf: [MaybeUninit<u8>; HMAC_B64URL_LEN] =
            [const { MaybeUninit::uninit() }; HMAC_B64URL_LEN];
        let expected_b64: &str = base64url_encode_32_into(&expected_mac, &mut expected_buf);
        if !constant_time_eq(expected_b64.as_bytes(), sig_b64url.as_bytes()) {
            return Err(CookieVerifyStatus::Tampered);
        }
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        let effective_max_age: Option<u64> = key.max_age_secs.or(inner.max_age_secs);
        if let Some(max_age) = effective_max_age {
            let max_issued: u64 = now_unix.saturating_add(inner.clock_skew_secs);
            let expires_at: u64 = issued_at
                .saturating_add(max_age)
                .saturating_add(inner.clock_skew_secs);
            if issued_at > max_issued || now_unix > expires_at {
                return Err(CookieVerifyStatus::Expired);
            }
        }
        let rotation_needed: bool = key_idx != inner.active_index;
        Ok((kid, plain_value, issued_at, rotation_needed))
    }

    /// Signs a raw `Set-Cookie` header value with the active key, enforcing RFC 6265bis prefix invariants.
    ///
    /// Already-signed cookies matching the active key are passed through without double-signing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Set-Cookie` header value (`name=value; Path=/; ...`).
    ///
    /// # Returns
    ///
    /// - `Result<String, SignedCookiesError>` - Signed `Set-Cookie` header value or validation error.
    pub fn sign_set_cookie_header(
        &self,
        raw_set_cookie: &str,
    ) -> Result<String, SignedCookiesError> {
        self.sign_set_cookie_header_at(raw_set_cookie, current_unix_secs())
    }

    /// Signs a raw `Set-Cookie` header value at an explicit Unix timestamp.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Set-Cookie` header value (`name=value; Path=/; ...`).
    /// - `u64` - Issuance Unix epoch timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<String, SignedCookiesError>` - Signed `Set-Cookie` header value or validation error.
    pub fn sign_set_cookie_header_at(
        &self,
        raw_set_cookie: &str,
        now_unix: u64,
    ) -> Result<String, SignedCookiesError> {
        let raw_bytes: &[u8] = raw_set_cookie.as_bytes();
        let (pair_slice, attrs_tail): (&str, &str) = match find_semicolon(raw_bytes) {
            Some(semi_pos) => (&raw_set_cookie[..semi_pos], &raw_set_cookie[semi_pos..]),
            None => (raw_set_cookie, ""),
        };
        let Some((raw_name, raw_value)) = pair_slice.split_once('=') else {
            return Err(SignedCookiesError::InvalidCookieValue);
        };
        let name: &str = raw_name.trim();
        let value: &str = raw_value.trim();
        if !is_valid_cookie_name(name) {
            return Err(SignedCookiesError::InvalidCookieName(name.to_owned()));
        }
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        let final_attrs: Cow<'_, str> =
            enforce_prefix_invariants(name, attrs_tail, inner.prefix_enforcement)?;
        let final_attrs_str: &str = final_attrs.as_ref();
        if value.is_empty() {
            let mut cleared: String = String::with_capacity(name.len() + 1 + final_attrs_str.len());
            cleared.push_str(name);
            cleared.push('=');
            cleared.push_str(final_attrs_str);
            return Ok(cleared);
        }
        let signed_value: Cow<'_, str> = if let Ok((_, _, _, rotation_needed)) =
            self.verify_cookie_slice_at(name, value, now_unix)
            && !rotation_needed
        {
            Cow::Borrowed(value)
        } else {
            if !is_valid_cookie_value(value) {
                return Err(SignedCookiesError::InvalidCookieValue);
            }
            Cow::Owned(self.sign_verified_cookie_unchecked(name, value, now_unix))
        };
        let signed_str: &str = signed_value.as_ref();
        let mut out: String =
            String::with_capacity(name.len() + 1 + signed_str.len() + final_attrs_str.len());
        out.push_str(name);
        out.push('=');
        out.push_str(signed_str);
        out.push_str(final_attrs_str);
        Ok(out)
    }

    /// Evaluates incoming request `Cookie` headers, updates headers/attributes, and returns whether to continue.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when request processing should continue; `false` when `Reject400` in `Enforce` mode triggered.
    pub fn verify_request(&self, ctx: &mut Context) -> bool {
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        let stripe: &SignedCookiesTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        if inner.has_exclusions && self.is_path_excluded(ctx.get_request().get_path().as_str()) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let can_mutate: bool = inner.mode == SignedCookiesMode::Enforce
            && (inner.unwrap_verified_cookies
                || inner.tamper_policy == TamperPolicy::StripTampered);
        let mut verified: Vec<VerifiedCookie> = Vec::new();
        let mut rejected: Vec<RejectedCookie> = Vec::new();
        let mut has_rotation_needed: bool = false;
        let mut parsed_count: usize = 0;
        let mut header_mutated: bool = false;
        let mut verified_inc: u64 = 0;
        let mut tampered_inc: u64 = 0;
        let mut expired_inc: u64 = 0;
        let mut cached_now_unix: Option<u64> = None;
        let rebuilt_cookie: Option<String> = {
            let Some(raw_cookies) =
                find_request_header_values(ctx.get_request().get_headers(), COOKIE)
            else {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return true;
            };
            if raw_cookies.is_empty() {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            let mut kept_pairs: Vec<(&str, &str)> = Vec::new();
            for header_val in raw_cookies {
                let scan_limit: usize =
                    header_val.floor_char_boundary(header_val.len().min(MAX_COOKIE_HEADER_BYTES));
                let bounded: &str = &header_val[..scan_limit];
                let bounded_bytes: &[u8] = bounded.as_bytes();
                let mut pos: usize = 0;
                while pos < scan_limit && parsed_count < MAX_COOKIES_PER_REQUEST {
                    let (eq_opt, pair_end): (Option<usize>, usize) =
                        match find_semi_or_eq(&bounded_bytes[pos..]) {
                            Some((rel, BYTE_EQUAL)) => {
                                let eq_pos: usize = pos + rel;
                                let end: usize = match find_semicolon(&bounded_bytes[eq_pos + 1..])
                                {
                                    Some(semi_rel) => eq_pos + 1 + semi_rel,
                                    None => scan_limit,
                                };
                                (Some(eq_pos), end)
                            }
                            Some((rel, _)) => (None, pos + rel),
                            None => (None, scan_limit),
                        };
                    let next_pos: usize = if pair_end < scan_limit {
                        pair_end + 1
                    } else {
                        scan_limit
                    };
                    if let Some(eq_pos) = eq_opt {
                        let name: &str = bounded[pos..eq_pos].trim();
                        let raw_val: &str = bounded[eq_pos + 1..pair_end].trim();
                        if is_valid_cookie_name(name) {
                            parsed_count += 1;
                            if !self.is_cookie_governed(name) {
                                if can_mutate {
                                    kept_pairs.push((name, raw_val));
                                }
                            } else {
                                let now_unix: u64 =
                                    *cached_now_unix.get_or_insert_with(current_unix_secs);
                                match self.verify_cookie_slice_at(name, raw_val, now_unix) {
                                    Ok((kid, plain_slice, issued_at, rotation_needed)) => {
                                        verified_inc += 1;
                                        if rotation_needed {
                                            has_rotation_needed = true;
                                        }
                                        if inner.unwrap_verified_cookies
                                            && inner.mode == SignedCookiesMode::Enforce
                                        {
                                            kept_pairs.push((name, plain_slice));
                                            header_mutated = true;
                                        } else if can_mutate {
                                            kept_pairs.push((name, raw_val));
                                        }
                                        verified.push(VerifiedCookie {
                                            name: name.to_owned(),
                                            value: plain_slice.to_owned(),
                                            kid: kid.to_owned(),
                                            issued_at,
                                            rotation_needed,
                                        });
                                    }
                                    Err(status) => {
                                        if status == CookieVerifyStatus::Expired {
                                            expired_inc += 1;
                                        } else {
                                            tampered_inc += 1;
                                        }
                                        rejected.push(RejectedCookie {
                                            name: name.to_owned(),
                                            status,
                                        });
                                        if inner.mode == SignedCookiesMode::Enforce
                                            && inner.tamper_policy == TamperPolicy::StripTampered
                                        {
                                            header_mutated = true;
                                        } else if can_mutate {
                                            kept_pairs.push((name, raw_val));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    pos = next_pos;
                }
            }
            let will_reject: bool = !rejected.is_empty()
                && inner.mode == SignedCookiesMode::Enforce
                && inner.tamper_policy == TamperPolicy::Reject400;
            if header_mutated && !will_reject && !kept_pairs.is_empty() {
                let mut total_bytes: usize = 0;
                for (idx, (k, v)) in kept_pairs.iter().enumerate() {
                    if idx > 0 {
                        total_bytes += COOKIE_PAIR_SEP.len();
                    }
                    total_bytes += k.len() + 1 + v.len();
                }
                let mut rebuilt: String = String::with_capacity(total_bytes);
                for (idx, (k, v)) in kept_pairs.iter().enumerate() {
                    if idx > 0 {
                        rebuilt.push_str(COOKIE_PAIR_SEP);
                    }
                    rebuilt.push_str(k);
                    rebuilt.push('=');
                    rebuilt.push_str(v);
                }
                Some(rebuilt)
            } else {
                None
            }
        };
        if verified_inc > 0 {
            stripe.verified.fetch_add(verified_inc, Ordering::Relaxed);
        }
        if tampered_inc > 0 {
            stripe.tampered.fetch_add(tampered_inc, Ordering::Relaxed);
        }
        if expired_inc > 0 {
            stripe.expired.fetch_add(expired_inc, Ordering::Relaxed);
        }
        let should_reject: bool = !rejected.is_empty()
            && inner.mode == SignedCookiesMode::Enforce
            && inner.tamper_policy == TamperPolicy::Reject400;
        if header_mutated && !should_reject {
            let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            if let Some(rebuilt) = rebuilt_cookie {
                set_request_header_in_place(headers, COOKIE, rebuilt);
            } else {
                let _: Option<VecDeque<String>> = headers.remove(COOKIE);
            }
        }
        if inner.forward_headers && !verified.is_empty() {
            let mut verified_names: String = String::new();
            let mut rotated_names: String = String::new();
            for item in &verified {
                if !verified_names.is_empty() {
                    verified_names.push(',');
                }
                verified_names.push_str(item.get_name().as_str());
                if item.get_rotation_needed() {
                    if !rotated_names.is_empty() {
                        rotated_names.push(',');
                    }
                    rotated_names.push_str(item.get_name().as_str());
                }
            }
            let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            set_request_header_in_place(headers, HEADER_SIGNED_COOKIES_VERIFIED, verified_names);
            if !rotated_names.is_empty() {
                set_request_header_in_place(headers, HEADER_SIGNED_COOKIES_ROTATED, rotated_names);
            }
        }
        let report: SignedCookiesReport = SignedCookiesReport {
            verified,
            rejected,
            has_rotation_needed,
        };
        store_report_reusing_slot(ctx, report);
        !should_reject
    }

    /// Signs outgoing governed `Set-Cookie` headers and transparently rotates retired-key cookies onto the active key.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Total number of outgoing cookies signed or rotated.
    pub fn sign_response(&self, ctx: &mut Context) -> usize {
        let inner: &SignedCookiesEngineInner = self.inner_ref();
        if inner.has_exclusions && self.is_path_excluded(ctx.get_request().get_path().as_str()) {
            return 0;
        }
        let has_rotation: bool = inner.auto_rotate_on_response
            && inner.mode == SignedCookiesMode::Enforce
            && find_report_ref(ctx).is_some_and(SignedCookiesReport::get_has_rotation_needed);
        let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
        let mut has_set_cookie: bool = false;
        let mut has_mixed_case_sc: bool = false;
        if !resp_headers.is_empty() {
            for (name, values) in resp_headers.iter() {
                if !values.is_empty() && name.eq_ignore_ascii_case(SET_COOKIE) {
                    has_set_cookie = true;
                    if name.as_str() != SET_COOKIE {
                        has_mixed_case_sc = true;
                    }
                }
            }
        }
        if !has_set_cookie && !has_rotation {
            return 0;
        }
        let now_unix: u64 = current_unix_secs();
        let stripe: &SignedCookiesTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        if !has_mixed_case_sc && !has_rotation {
            let mut signed_count: usize = 0;
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            for (k, values) in headers.iter_mut() {
                if k.as_str() == SET_COOKIE {
                    for raw_sc in values.iter_mut() {
                        let pair_part: &str = match find_semicolon(raw_sc.as_bytes()) {
                            Some(idx) => &raw_sc[..idx],
                            None => raw_sc.as_str(),
                        };
                        if let Some((n, _)) = pair_part.split_once('=') {
                            let cookie_name: &str = n.trim();
                            if inner.mode == SignedCookiesMode::Enforce
                                && self.is_cookie_governed(cookie_name)
                                && let Ok(signed) = self.sign_set_cookie_header_at(raw_sc, now_unix)
                            {
                                *raw_sc = signed;
                                signed_count += 1;
                            }
                        }
                    }
                    break;
                }
            }
            if signed_count > 0 {
                stripe
                    .signed
                    .fetch_add(signed_count as u64, Ordering::Relaxed);
            }
            return signed_count;
        }
        let rotation_report: Option<SignedCookiesReport> = if has_rotation {
            find_report_ref(ctx).cloned()
        } else {
            None
        };
        let existing_set_cookies: Vec<String> = if has_set_cookie {
            let mut collected: Vec<String> = Vec::new();
            for (name, values) in ctx.get_response().get_headers() {
                if name.eq_ignore_ascii_case(SET_COOKIE) {
                    collected.extend(values.iter().cloned());
                }
            }
            collected
        } else {
            Vec::new()
        };
        let mut emitted_names: Vec<String> = Vec::with_capacity(existing_set_cookies.len());
        let mut updated_headers: Vec<String> = Vec::with_capacity(existing_set_cookies.len() + 2);
        let mut signed_count: usize = 0;
        let mut rotated_count: usize = 0;
        for raw_sc in &existing_set_cookies {
            let pair_part: &str = match find_semicolon(raw_sc.as_bytes()) {
                Some(idx) => &raw_sc[..idx],
                None => raw_sc.as_str(),
            };
            let cookie_name_opt: Option<&str> = pair_part
                .split_once('=')
                .map(|(n, _): (&str, &str)| n.trim());
            if let Some(cookie_name) = cookie_name_opt {
                emitted_names.push(cookie_name.to_owned());
                if inner.mode == SignedCookiesMode::Enforce
                    && self.is_cookie_governed(cookie_name)
                    && let Ok(signed) = self.sign_set_cookie_header_at(raw_sc, now_unix)
                {
                    updated_headers.push(signed);
                    signed_count += 1;
                    continue;
                }
            }
            updated_headers.push(raw_sc.clone());
        }
        if let Some(report) = rotation_report {
            for item in report.get_verified() {
                if !item.get_rotation_needed() {
                    continue;
                }
                let name: &str = item.get_name().as_str();
                if emitted_names
                    .iter()
                    .any(|emitted: &String| emitted.as_str() == name)
                {
                    continue;
                }
                let signed_val: String =
                    self.sign_verified_cookie_unchecked(name, item.get_value().as_str(), now_unix);
                let final_attrs: Cow<'_, str> =
                    harden_prefix_attrs(name, inner.rotation_cookie_attrs_prefixed.as_ref());
                let final_attrs_str: &str = final_attrs.as_ref();
                let mut sc_line: String = String::with_capacity(
                    name.len() + 1 + signed_val.len() + final_attrs_str.len(),
                );
                sc_line.push_str(name);
                sc_line.push('=');
                sc_line.push_str(signed_val.as_str());
                sc_line.push_str(final_attrs_str);
                updated_headers.push(sc_line);
                rotated_count += 1;
            }
        }
        if signed_count > 0 || rotated_count > 0 {
            ctx.get_mut_response()
                .get_mut_headers()
                .retain(|k: &String, _: &mut VecDeque<String>| !k.eq_ignore_ascii_case(SET_COOKIE));
            for line in updated_headers {
                ctx.get_mut_response().add_header(SET_COOKIE, line);
            }
            if signed_count > 0 {
                stripe
                    .signed
                    .fetch_add(signed_count as u64, Ordering::Relaxed);
            }
            if rotated_count > 0 {
                stripe
                    .rotated
                    .fetch_add(rotated_count as u64, Ordering::Relaxed);
            }
        }
        signed_count + rotated_count
    }

    /// Emits the frozen `400 Bad Request` JSON wire response onto `stream` and mirrors it in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport write result.
    pub(crate) async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Result<(), ResponseError> {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::BadRequest.code())
            .set_header(CONTENT_TYPE, JSON_CONTENT_TYPE)
            .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
            .set_body(BODY_400_JSON);
        stream.try_send(FROZEN_400_WIRE).await
    }

    /// Aggregates all 32 atomic telemetry stripes into a point-in-time [`SignedCookiesMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `SignedCookiesMetricsSnapshot` - Aggregated counters across all worker stripes.
    pub fn metrics(&self) -> SignedCookiesMetricsSnapshot {
        let mut snap: SignedCookiesMetricsSnapshot = SignedCookiesMetricsSnapshot::default();
        for stripe in self.inner_ref().telemetry.iter() {
            snap.verified += stripe.verified.load(Ordering::Relaxed);
            snap.signed += stripe.signed.load(Ordering::Relaxed);
            snap.rotated += stripe.rotated.load(Ordering::Relaxed);
            snap.tampered += stripe.tampered.load(Ordering::Relaxed);
            snap.expired += stripe.expired.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        for stripe in self.inner_ref().telemetry.iter() {
            stripe.verified.store(0, Ordering::Relaxed);
            stripe.signed.store(0, Ordering::Relaxed);
            stripe.rotated.store(0, Ordering::Relaxed);
            stripe.tampered.store(0, Ordering::Relaxed);
            stripe.expired.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller for [`SignedCookiesPlugin`].
impl SignedCookiesPlugin {
    /// Initializes the global [`SignedCookiesEngine`] installed into [`SignedCookiesRequestHook`] and [`SignedCookiesResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `SignedCookiesConfig` - Declarative signed-cookies configuration.
    ///
    /// # Returns
    ///
    /// - `Result<SignedCookiesEngine, SignedCookiesError>` - Installed engine handle or error.
    pub fn init(config: SignedCookiesConfig) -> Result<SignedCookiesEngine, SignedCookiesError> {
        let engine: SignedCookiesEngine = SignedCookiesEngine::new(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs a pre-built [`SignedCookiesEngine`] into the global plugin hook state.
    ///
    /// # Arguments
    ///
    /// - `SignedCookiesEngine` - Compiled signed-cookies engine.
    ///
    /// # Returns
    ///
    /// - `Result<(), SignedCookiesError>` - `Ok(())` on first initialization, or `AlreadyInitialized`.
    pub fn init_with_engine(engine: SignedCookiesEngine) -> Result<(), SignedCookiesError> {
        GLOBAL_SIGNED_COOKIES_ENGINE
            .set(engine)
            .map_err(|_| SignedCookiesError::AlreadyInitialized)
    }

    /// Reports whether the global [`SignedCookiesEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`SignedCookiesPlugin::init`] succeeds.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_SIGNED_COOKIES_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`SignedCookiesEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SignedCookiesEngine>` - Cloned engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<SignedCookiesEngine> {
        GLOBAL_SIGNED_COOKIES_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SignedCookiesMetricsSnapshot>` - Telemetry snapshot, or `None`.
    pub fn metrics() -> Option<SignedCookiesMetricsSnapshot> {
        GLOBAL_SIGNED_COOKIES_ENGINE
            .get()
            .map(SignedCookiesEngine::metrics)
    }

    /// Extracts the [`SignedCookiesReport`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<SignedCookiesReport>` - Cloned verification report, or `None`.
    pub fn get_report(ctx: &Context) -> Option<SignedCookiesReport> {
        find_report_ref(ctx).cloned()
    }
}

/// Implements [`ServerHook`] for [`SignedCookiesRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for SignedCookiesRequestHook {
    /// Verifies signed cookies synchronously without allocating a future whenever the request continues.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to defer `400` wire emission to `handle`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_SIGNED_COOKIES_ENGINE.get() else {
            return Some(Status::Continue);
        };
        if engine.verify_request(ctx) {
            Some(Status::Continue)
        } else {
            None
        }
    }

    /// Constructs [`SignedCookiesRequestHook`] for async rejection wire delivery.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Emits the frozen `400 Bad Request` response when `try_handle_sync` deferred a rejected request.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending `400`, or `Status::Continue` if uninitialized.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_SIGNED_COOKIES_ENGINE.get() else {
            return Status::Continue;
        };
        let _: Result<(), ResponseError> = engine.send_rejection(stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`SignedCookiesResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for SignedCookiesResponseHook {
    /// Signs outgoing governed `Set-Cookie` headers and emits transparently rotated cookies synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)` with zero future allocation.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_SIGNED_COOKIES_ENGINE.get() {
            let _: usize = engine.sign_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`SignedCookiesResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Fallback async handler mirroring [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_SIGNED_COOKIES_ENGINE.get() {
            let _: usize = engine.sign_response(ctx);
        }
        Status::Continue
    }
}
