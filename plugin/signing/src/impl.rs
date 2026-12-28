use super::*;

/// Inherent implementation of [`Sha256State`].
impl Sha256State {
    /// Creates a fresh FIPS 180-4 SHA-256 streaming hasher.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized SHA-256 state.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buffer: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// Creates a streaming SHA-256 hasher resumed from a precomputed block midstate.
    ///
    /// # Arguments
    ///
    /// - `[u32; 8]` - Precomputed SHA-256 midstate words.
    /// - `u64` - Number of prefix bytes already compressed into `state`.
    ///
    /// # Returns
    ///
    /// - `Self` - Resumed streaming SHA-256 state.
    #[inline(always)]
    pub(crate) fn from_midstate(state: [u32; 8], prefix_bytes: u64) -> Self {
        Self {
            state,
            buffer: [0u8; 64],
            buf_len: 0,
            total_bytes: prefix_bytes,
        }
    }

    /// Absorbs `data` into the streaming SHA-256 state without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice to absorb.
    #[inline]
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Self {
            state,
            buffer,
            buf_len,
            total_bytes,
        } = self;
        *total_bytes = total_bytes.wrapping_add(data.len() as u64);
        if *buf_len > 0 {
            let need: usize = 64 - *buf_len;
            let take: usize = data.len().min(need);
            buffer[*buf_len..*buf_len + take].copy_from_slice(&data[..take]);
            *buf_len += take;
            data = &data[take..];
            if *buf_len == 64 {
                sha256_compress(state, buffer);
                *buf_len = 0;
            }
        }
        let (blocks, rem): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
        for block in blocks {
            sha256_compress(state, block);
        }
        if !rem.is_empty() {
            buffer[..rem.len()].copy_from_slice(rem);
            *buf_len = rem.len();
        }
    }

    /// Applies FIPS 180-4 padding and returns the final native-endian 8-word SHA-256 state.
    ///
    /// # Returns
    ///
    /// - `[u32; 8]` - Final native-endian SHA-256 state words.
    #[inline]
    pub(crate) fn finalize_words(mut self) -> [u32; 8] {
        let Self {
            state,
            buffer,
            buf_len,
            total_bytes,
        } = &mut self;
        let bit_len: u64 = total_bytes.wrapping_mul(8);
        let rem: usize = *buf_len;
        buffer[rem] = 0x80;
        let mut idx: usize = rem + 1;
        while idx < 64 {
            buffer[idx] = 0;
            idx += 1;
        }
        if rem < 56 {
            buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress(state, buffer);
        } else {
            sha256_compress(state, buffer);
            let mut tail: [u8; 64] = [0u8; 64];
            tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress(state, &tail);
        }
        *state
    }

    /// Applies FIPS 180-4 padding and returns the final 256-bit digest.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - Final 32-byte SHA-256 digest.
    #[cfg(test)]
    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        let words: [u32; 8] = self.finalize_words();
        sha256_state_to_bytes(&words)
    }
}

/// Implements [`Display`] for [`SigningError`].
impl Display for SigningError {
    /// Formats a human-readable validation error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::EmptyKeyId => ERR_EMPTY_KEY_ID,
            Self::EmptyKeySecret => ERR_EMPTY_KEY_SECRET,
            Self::DuplicateKeyId => ERR_DUPLICATE_KEY_ID,
            Self::NoKeysConfigured => ERR_NO_KEYS,
            Self::InvalidMaxSkew => ERR_INVALID_MAX_SKEW,
            Self::EmptyHeaderName => ERR_EMPTY_HEADER_NAME,
            Self::EmptyPathPrefix => ERR_EMPTY_PATH_PREFIX,
        };
        formatter.write_str(msg)
    }
}

/// Implements [`Error`] for [`SigningError`].
impl Error for SigningError {}

/// Implements [`Debug`] for [`SigningKey`] while redacting the secret bytes.
impl Debug for SigningKey {
    /// Formats key metadata without exposing secret key material.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct(DEBUG_SIGNING_KEY)
            .field(DEBUG_FIELD_KEY_ID, &self.key_id)
            .field(DEBUG_FIELD_SECRET, &REDACTED_SECRET)
            .field(DEBUG_FIELD_EXPIRES_AT, &self.expires_at)
            .finish()
    }
}

/// Inherent builder methods for [`SigningKey`].
impl SigningKey {
    /// Creates a new non-expiring HMAC-SHA256 signing key.
    ///
    /// # Arguments
    ///
    /// - `K` - Unique key identifier.
    /// - `S` - Secret key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed [`SigningKey`].
    pub fn new<K, S>(key_id: K, secret: S) -> Self
    where
        K: Into<String>,
        S: AsRef<[u8]>,
    {
        Self {
            key_id: key_id.into(),
            secret: secret.as_ref().to_vec(),
            expires_at: None,
        }
    }

    /// Sets an optional Unix epoch expiration timestamp (in seconds) for key rotation retirement.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unix timestamp in seconds at which this key expires.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`SigningKey`].
    pub fn with_expires_at(mut self, expires_at: u64) -> Self {
        self.set_expires_at(Some(expires_at));
        self
    }
}

/// Inherent builder methods for [`SigningInput`].
impl<'a> SigningInput<'a> {
    /// Creates a new [`SigningInput`] for outbound request signing.
    ///
    /// # Arguments
    ///
    /// - `&'a str` - HTTP method token.
    /// - `&'a str` - Canonical request path.
    /// - `&'a str` - Unix timestamp string in seconds.
    /// - `&'a str` - Per-request nonce string.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed [`SigningInput`] with empty query, headers, and body.
    pub fn new(method: &'a str, path: &'a str, timestamp: &'a str, nonce: &'a str) -> Self {
        Self {
            method,
            path,
            query: &[],
            timestamp,
            nonce,
            signed_headers: &[],
            body: &[],
        }
    }

    /// Attaches query `(key, value)` pairs to sign.
    ///
    /// # Arguments
    ///
    /// - `&'a [(&'a str, &'a str)]` - Query parameter pairs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`SigningInput`].
    pub fn with_query(mut self, query: &'a [(&'a str, &'a str)]) -> Self {
        self.set_query(query);
        self
    }

    /// Attaches ordered `(header_name, header_value)` pairs to sign.
    ///
    /// # Arguments
    ///
    /// - `&'a [(&'a str, &'a str)]` - Signed header pairs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`SigningInput`].
    pub fn with_signed_headers(mut self, signed_headers: &'a [(&'a str, &'a str)]) -> Self {
        self.set_signed_headers(signed_headers);
        self
    }

    /// Attaches raw request body bytes to digest and bind into the signature.
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - Request body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`SigningInput`].
    pub fn with_body(mut self, body: &'a [u8]) -> Self {
        self.set_body(body);
        self
    }
}

/// Implements [`Default`] for [`SigningConfig`].
impl Default for SigningConfig {
    /// Creates a default [`SigningConfig`] using standard `X-Signature-*` headers and 300s skew.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration (keys must be added before compilation).
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            mode: SigningMode::Block,
            key_id_header: DEFAULT_KEY_ID_HEADER.to_owned(),
            timestamp_header: DEFAULT_TIMESTAMP_HEADER.to_owned(),
            nonce_header: DEFAULT_NONCE_HEADER.to_owned(),
            signature_header: DEFAULT_SIGNATURE_HEADER.to_owned(),
            signed_headers: Vec::new(),
            include_prefixes: Vec::new(),
            exempt_prefixes: Vec::new(),
            method_mask: SIGNING_METHOD_ANY,
            max_skew_secs: DEFAULT_MAX_SKEW_SECS,
            max_nonces: DEFAULT_MAX_NONCES,
            require_nonce: true,
        }
    }
}

/// Inherent fluent builders for [`SigningConfig`].
impl SigningConfig {
    /// Creates a [`SigningConfig`] seeded with one initial signing key.
    ///
    /// # Arguments
    ///
    /// - `SigningKey` - Initial HMAC-SHA256 signing key.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized configuration.
    pub fn with_single_key(key: SigningKey) -> Self {
        Self::default().with_key(key)
    }

    /// Appends a signing key to the zero-downtime key rotation ring.
    ///
    /// # Arguments
    ///
    /// - `SigningKey` - Key to register.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_key(mut self, key: SigningKey) -> Self {
        self.get_mut_keys().push(key);
        self
    }

    /// Sets enforcement mode ([`SigningMode::Block`] or [`SigningMode::Monitor`]).
    ///
    /// # Arguments
    ///
    /// - `SigningMode` - Enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: SigningMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Overrides the request header carrying the signing key ID.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (lowercased during compilation).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_key_id_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_key_id_header(header.into());
        self
    }

    /// Overrides the request header carrying the Unix timestamp in seconds.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (lowercased during compilation).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_timestamp_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_timestamp_header(header.into());
        self
    }

    /// Overrides the request header carrying the per-request anti-replay nonce.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (lowercased during compilation).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_nonce_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_nonce_header(header.into());
        self
    }

    /// Overrides the request header carrying the HMAC-SHA256 signature.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (lowercased during compilation).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_signature_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_signature_header(header.into());
        self
    }

    /// Adds an extra request header name to bind into the canonical signing base.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (lowercased during compilation).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_signed_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_signed_headers().push(header.into());
        self
    }

    /// Adds a segment-bounded path prefix that requires request signing.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix (for example `"/api/v1"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_include_prefixes().push(prefix.into());
        self
    }

    /// Adds a segment-bounded path prefix exempt from request signing.
    ///
    /// # Arguments
    ///
    /// - `S` - Exempt path prefix (for example `"/healthz"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Sets the HTTP method bitmask enforced by the plugin.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `SIGNING_METHOD_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_method_mask(mut self, method_mask: u16) -> Self {
        self.set_method_mask(method_mask);
        self
    }

    /// Sets the maximum allowed absolute clock skew window in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Clock skew tolerance in seconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_skew_secs(mut self, max_skew_secs: u64) -> Self {
        self.set_max_skew_secs(max_skew_secs);
        self
    }

    /// Sets the maximum tracked nonce entries across all 64 replay shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Total nonce cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_nonces(mut self, max_nonces: usize) -> Self {
        self.set_max_nonces(max_nonces);
        self
    }

    /// Sets whether non-empty nonce headers and replay checks are required.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enforce nonce presence and replay rejection.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_require_nonce(mut self, require_nonce: bool) -> Self {
        self.set_require_nonce(require_nonce);
        self
    }
}

/// Inherent implementation of [`SigningEngineInner`].
impl SigningEngineInner {
    /// Selects one of 32 cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `&SigningTelemetryStripe` - Borrowed telemetry stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn stripe(&self) -> &SigningTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Increments the telemetry counter corresponding to `outcome`.
    ///
    /// # Arguments
    ///
    /// - `SigningOutcome` - Recorded outcome.
    #[inline(always)]
    fn record_outcome(&self, outcome: SigningOutcome) {
        let stripe: &SigningTelemetryStripe = self.stripe();
        match outcome {
            SigningOutcome::Verified => {
                let _: u64 = stripe.verified.fetch_add(1, Ordering::Relaxed);
            }
            SigningOutcome::RejectedMissing => {
                let _: u64 = stripe.rejected_missing.fetch_add(1, Ordering::Relaxed);
            }
            SigningOutcome::RejectedUnknownKey => {
                let _: u64 = stripe.rejected_unknown_key.fetch_add(1, Ordering::Relaxed);
            }
            SigningOutcome::RejectedExpired => {
                let _: u64 = stripe.rejected_expired.fetch_add(1, Ordering::Relaxed);
            }
            SigningOutcome::RejectedReplay => {
                let _: u64 = stripe.rejected_replay.fetch_add(1, Ordering::Relaxed);
            }
            SigningOutcome::RejectedSignature => {
                let _: u64 = stripe.rejected_signature.fetch_add(1, Ordering::Relaxed);
            }
            SigningOutcome::Bypassed => {
                let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Checks whether a request method and path fall inside the signing policy scope.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when signature verification applies; `false` when bypassed.
    #[inline]
    fn should_verify(&self, request: &Request) -> bool {
        let Self {
            method_mask,
            include_prefixes,
            include_mask,
            include_has_root,
            include_min_len,
            exempt_prefixes,
            exempt_mask,
            exempt_has_root,
            exempt_min_len,
            ..
        } = self;
        if (method_to_mask(request.get_method()) & *method_mask) == 0 {
            return false;
        }
        let path: &str = request.get_path().as_str();
        if !exempt_prefixes.is_empty()
            && prefix_filter_may_match(path, exempt_mask, *exempt_has_root, *exempt_min_len)
        {
            for exempt in exempt_prefixes {
                if path_matches_prefix(path, exempt) {
                    return false;
                }
            }
        }
        if !include_prefixes.is_empty() {
            if !prefix_filter_may_match(path, include_mask, *include_has_root, *include_min_len) {
                return false;
            }
            let mut matched: bool = false;
            for inc in include_prefixes {
                if path_matches_prefix(path, inc) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return false;
            }
        }
        true
    }

    /// Resolves a compiled signing key using the compact linear ring when small before hashing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Trimmed key identifier.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledKey>` - Matching precomputed key midstate, if registered.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn lookup_key(&self, key_id: &str) -> Option<&CompiledKey> {
        let Self {
            keys, keys_small, ..
        } = self;
        if !keys_small.is_empty() {
            let kb: &[u8] = key_id.as_bytes();
            let klen: usize = kb.len();
            for (kid, compiled) in keys_small.iter() {
                if kid.len() == klen && kid.as_bytes() == kb {
                    return Some(compiled);
                }
            }
            return None;
        }
        keys.get(key_id)
    }

    /// Atomically checks and records `(key_id, nonce)` in its cache-line-aligned replay shard.
    ///
    /// # Arguments
    ///
    /// - `&str` - Key identifier.
    /// - `&str` - Request nonce value.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the nonce is fresh and recorded; `false` on replay.
    fn check_and_record_nonce(&self, key_id: &str, nonce: &str, now_secs: u64) -> bool {
        let Self {
            nonce_shards,
            max_skew_secs,
            max_nonces_per_shard,
            ..
        } = self;
        let fp: u64 = nonce_fingerprint(key_id, nonce);
        let shard_idx: usize = (fp as usize) & NONCE_SHARD_MASK;
        let shard: &NonceShard = &nonce_shards[shard_idx];
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<u64, u64>> =
            shard.map.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(&expires_at) = guard.get(&fp)
            && expires_at > now_secs
        {
            return false;
        }
        if guard.len() >= *max_nonces_per_shard {
            guard.retain(|_: &u64, exp: &mut u64| *exp > now_secs);
            if guard.len() >= *max_nonces_per_shard {
                let mut oldest_key: u64 = fp;
                let mut oldest_exp: u64 = u64::MAX;
                for (&key_fp, &exp) in guard.iter() {
                    if exp < oldest_exp {
                        oldest_exp = exp;
                        oldest_key = key_fp;
                    }
                }
                let _: Option<u64> = guard.remove(&oldest_key);
            }
        }
        let expiry: u64 = now_secs.saturating_add(max_skew_secs.saturating_mul(2));
        let _: Option<u64> = guard.insert(fp, expiry);
        true
    }

    /// Computes the streaming zero-allocation HMAC-SHA256 tag over the canonical signing base.
    ///
    /// # Arguments
    ///
    /// - `&CompiledKey` - Precomputed per-key ipad/opad midstate pair.
    /// - `&Request` - Incoming HTTP request.
    /// - `&str` - Raw timestamp header string.
    /// - `&str` - Raw nonce header string.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - Expected 256-bit HMAC-SHA256 tag.
    fn compute_request_mac(
        &self,
        key: &CompiledKey,
        request: &Request,
        ts_raw: &str,
        nonce_raw: &str,
    ) -> [u8; 32] {
        let Self { signed_headers, .. } = self;
        let headers: &RequestHeaders = request.get_headers();
        let body: &[u8] = request.get_body().as_slice();
        let body_hex_buf: [u8; 64];
        let body_hex: &[u8; 64] = if body.is_empty() {
            EMPTY_BODY_SHA256_HEX
        } else {
            let body_digest: [u8; 32] = sha256_bytes(body);
            body_hex_buf = encode_hex_32(&body_digest);
            &body_hex_buf
        };
        let method_b: &[u8] = method_as_bytes(request.get_method());
        let path_b: &[u8] = request.get_path().as_bytes();
        let ts_b: &[u8] = ts_raw.as_bytes();
        let nonce_b: &[u8] = nonce_raw.as_bytes();
        let querys: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_querys();
        let mut stack: [MaybeUninit<u8>; STACK_CANONICAL_CAP] =
            [const { MaybeUninit::uninit() }; STACK_CANONICAL_CAP];
        let mut q_stack: [(&str, &str); STACK_QUERY_SORT_CAP] = [("", ""); STACK_QUERY_SORT_CAP];
        let mut q_len: usize = 0;
        let mut q_fits: bool = true;
        let mut q_bytes_len: usize = 0;
        for (k, vals) in querys {
            for v in vals {
                if q_len < STACK_QUERY_SORT_CAP {
                    if q_len > 0 {
                        q_bytes_len += 1;
                    }
                    q_bytes_len += k.len() + 1 + v.len();
                    q_stack[q_len] = (k.as_str(), v.as_str());
                    q_len += 1;
                } else {
                    q_fits = false;
                    break;
                }
            }
            if !q_fits {
                break;
            }
        }
        let mut est_hdr_len: usize = 0;
        for hdr_name in signed_headers {
            est_hdr_len += hdr_name.len() + 2;
            if let Some(val) = find_header_back_ref(headers, hdr_name) {
                est_hdr_len += val.trim().len();
            }
        }
        let total_len: usize = method_b.len()
            + 1
            + path_b.len()
            + 1
            + q_bytes_len
            + 1
            + ts_b.len()
            + 1
            + nonce_b.len()
            + 1
            + est_hdr_len
            + 64;
        if q_fits && total_len <= STACK_CANONICAL_CAP {
            if q_len > 1 {
                q_stack[..q_len].sort_unstable();
            }
            let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
            let mut pos: usize = 0;
            unsafe {
                copy_nonoverlapping(method_b.as_ptr(), dst.add(pos), method_b.len());
                pos += method_b.len();
                dst.add(pos).write(b'\n');
                pos += 1;
                copy_nonoverlapping(path_b.as_ptr(), dst.add(pos), path_b.len());
                pos += path_b.len();
                dst.add(pos).write(b'\n');
                pos += 1;
                for (i, &(k, v)) in q_stack[..q_len].iter().enumerate() {
                    if i > 0 {
                        dst.add(pos).write(b'&');
                        pos += 1;
                    }
                    copy_nonoverlapping(k.as_ptr(), dst.add(pos), k.len());
                    pos += k.len();
                    dst.add(pos).write(b'=');
                    pos += 1;
                    copy_nonoverlapping(v.as_ptr(), dst.add(pos), v.len());
                    pos += v.len();
                }
                dst.add(pos).write(b'\n');
                pos += 1;
                copy_nonoverlapping(ts_b.as_ptr(), dst.add(pos), ts_b.len());
                pos += ts_b.len();
                dst.add(pos).write(b'\n');
                pos += 1;
                copy_nonoverlapping(nonce_b.as_ptr(), dst.add(pos), nonce_b.len());
                pos += nonce_b.len();
                dst.add(pos).write(b'\n');
                pos += 1;
                for hdr_name in signed_headers {
                    let hb: &[u8] = hdr_name.as_bytes();
                    copy_nonoverlapping(hb.as_ptr(), dst.add(pos), hb.len());
                    pos += hb.len();
                    dst.add(pos).write(b':');
                    pos += 1;
                    if let Some(val) = find_header_back_ref(headers, hdr_name) {
                        let vb: &[u8] = val.trim().as_bytes();
                        copy_nonoverlapping(vb.as_ptr(), dst.add(pos), vb.len());
                        pos += vb.len();
                    }
                    dst.add(pos).write(b'\n');
                    pos += 1;
                }
                copy_nonoverlapping(body_hex.as_ptr(), dst.add(pos), 64);
                pos += 64;
                let canonical: &[u8] = from_raw_parts(dst.cast_const(), pos);
                let inner_words: [u32; 8] =
                    sha256_finalize_words_contiguous(key.ipad_state, canonical, 64);
                return hmac_finish_outer_words(key.opad_state, &inner_words);
            }
        }
        let mut inner: Sha256State = Sha256State::from_midstate(key.ipad_state, 64);
        inner.update(method_b);
        inner.update(BYTE_LF);
        inner.update(path_b);
        inner.update(BYTE_LF);
        feed_request_query_sorted(request, &mut inner);
        inner.update(BYTE_LF);
        inner.update(ts_b);
        inner.update(BYTE_LF);
        inner.update(nonce_b);
        inner.update(BYTE_LF);
        for hdr_name in signed_headers {
            inner.update(hdr_name.as_bytes());
            inner.update(BYTE_COLON);
            if let Some(val) = find_header_back_ref(headers, hdr_name) {
                inner.update(val.trim().as_bytes());
            }
            inner.update(BYTE_LF);
        }
        inner.update(body_hex);
        let inner_words: [u32; 8] = inner.finalize_words();
        hmac_finish_outer_words(key.opad_state, &inner_words)
    }

    /// Evaluates one HTTP request against the compiled signing policy at `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context receiving outcome and optional verified identity.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `SigningOutcome` - Verification or rejection outcome.
    fn evaluate_at(&self, ctx: &mut Context, now_secs: u64) -> SigningOutcome {
        let Self {
            key_id_header,
            timestamp_header,
            nonce_header,
            signature_header,
            max_skew_secs,
            require_nonce,
            ..
        } = self;
        let req: &Request = ctx.get_request();
        if !self.should_verify(req) {
            self.record_outcome(SigningOutcome::Bypassed);
            store_outcome_attr(ctx, SigningOutcome::Bypassed);
            return SigningOutcome::Bypassed;
        }
        let headers: &RequestHeaders = req.get_headers();
        let (key_id_opt, ts_opt, nonce_opt, sig_opt): (
            Option<&str>,
            Option<&str>,
            Option<&str>,
            Option<&str>,
        ) = extract_signing_headers(
            headers,
            key_id_header,
            timestamp_header,
            nonce_header,
            signature_header,
        );
        let Some(key_id_raw) = key_id_opt else {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        };
        let key_id: &str = key_id_raw.trim();
        let Some(ts_raw) = ts_opt else {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        };
        let ts_trimmed: &str = ts_raw.trim();
        let Some(timestamp) = parse_ascii_u64(ts_trimmed) else {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        };
        let nonce_trimmed: &str = nonce_opt.map(str::trim).unwrap_or_default();
        if *require_nonce && nonce_trimmed.is_empty() {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        }
        let Some(sig_raw) = sig_opt else {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        };
        let Some(provided_mac) = decode_signature_hex(sig_raw) else {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        };
        if key_id.is_empty() {
            self.record_outcome(SigningOutcome::RejectedMissing);
            store_outcome_attr(ctx, SigningOutcome::RejectedMissing);
            return SigningOutcome::RejectedMissing;
        }
        let Some(compiled_key) = self.lookup_key(key_id) else {
            self.record_outcome(SigningOutcome::RejectedUnknownKey);
            store_outcome_attr(ctx, SigningOutcome::RejectedUnknownKey);
            return SigningOutcome::RejectedUnknownKey;
        };
        if let Some(exp) = compiled_key.expires_at
            && now_secs >= exp
        {
            self.record_outcome(SigningOutcome::RejectedExpired);
            store_outcome_attr(ctx, SigningOutcome::RejectedExpired);
            return SigningOutcome::RejectedExpired;
        }
        if timestamp.abs_diff(now_secs) > *max_skew_secs {
            self.record_outcome(SigningOutcome::RejectedExpired);
            store_outcome_attr(ctx, SigningOutcome::RejectedExpired);
            return SigningOutcome::RejectedExpired;
        }
        let expected_mac: [u8; 32] =
            self.compute_request_mac(compiled_key, req, ts_trimmed, nonce_trimmed);
        if !constant_time_eq_32(&expected_mac, &provided_mac) {
            self.record_outcome(SigningOutcome::RejectedSignature);
            store_outcome_attr(ctx, SigningOutcome::RejectedSignature);
            return SigningOutcome::RejectedSignature;
        }
        if !nonce_trimmed.is_empty()
            && !self.check_and_record_nonce(key_id, nonce_trimmed, now_secs)
        {
            self.record_outcome(SigningOutcome::RejectedReplay);
            store_outcome_attr(ctx, SigningOutcome::RejectedReplay);
            return SigningOutcome::RejectedReplay;
        }
        let mut kid_stack: [MaybeUninit<u8>; STACK_IDENTITY_KEY_CAP] =
            [MaybeUninit::uninit(); STACK_IDENTITY_KEY_CAP];
        let mut nonce_stack: [MaybeUninit<u8>; STACK_IDENTITY_NONCE_CAP] =
            [MaybeUninit::uninit(); STACK_IDENTITY_NONCE_CAP];
        let kid_bytes: &[u8] = key_id.as_bytes();
        let nonce_bytes: &[u8] = nonce_trimmed.as_bytes();
        let kid_len: usize = kid_bytes.len();
        let nonce_len: usize = nonce_bytes.len();
        let kid_owned: Option<String> = if kid_len <= STACK_IDENTITY_KEY_CAP {
            unsafe {
                copy_nonoverlapping(
                    kid_bytes.as_ptr(),
                    kid_stack.as_mut_ptr().cast::<u8>(),
                    kid_len,
                );
            }
            None
        } else {
            Some(key_id.to_owned())
        };
        let nonce_owned: Option<String> = if nonce_len <= STACK_IDENTITY_NONCE_CAP {
            unsafe {
                copy_nonoverlapping(
                    nonce_bytes.as_ptr(),
                    nonce_stack.as_mut_ptr().cast::<u8>(),
                    nonce_len,
                );
            }
            None
        } else {
            Some(nonce_trimmed.to_owned())
        };
        let kid_ref: &str = match kid_owned {
            Some(ref owned) => owned.as_str(),
            None => unsafe {
                from_utf8_unchecked(from_raw_parts(kid_stack.as_ptr().cast::<u8>(), kid_len))
            },
        };
        let nonce_ref: &str = match nonce_owned {
            Some(ref owned) => owned.as_str(),
            None => unsafe {
                from_utf8_unchecked(from_raw_parts(nonce_stack.as_ptr().cast::<u8>(), nonce_len))
            },
        };
        store_verified_attrs(ctx, kid_ref, timestamp, nonce_ref);
        self.record_outcome(SigningOutcome::Verified);
        SigningOutcome::Verified
    }

    /// Emits a `401 Unauthorized` rejection response using prebuilt HTTP/1.1 wire bytes or structured fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request/response context.
    /// - `SigningOutcome` - Rejection classification.
    async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        outcome: SigningOutcome,
    ) {
        let Self {
            wire_reject_missing,
            wire_reject_unknown_key,
            wire_reject_expired,
            wire_reject_replay,
            wire_reject_signature,
            ..
        } = self;
        let (wire, body): (&[u8], &[u8]) = match outcome {
            SigningOutcome::RejectedMissing => {
                (wire_reject_missing.as_slice(), BODY_REJECT_MISSING)
            }
            SigningOutcome::RejectedUnknownKey => {
                (wire_reject_unknown_key.as_slice(), BODY_REJECT_UNKNOWN_KEY)
            }
            SigningOutcome::RejectedExpired => {
                (wire_reject_expired.as_slice(), BODY_REJECT_EXPIRED)
            }
            SigningOutcome::RejectedReplay => (wire_reject_replay.as_slice(), BODY_REJECT_REPLAY),
            _ => (wire_reject_signature.as_slice(), BODY_REJECT_SIGNATURE),
        };
        let is_fast_h1: bool = ctx.get_request().get_version().is_http1_1()
            && !ctx.get_request().get_method().is_head();
        if is_fast_h1 {
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(HttpStatus::Unauthorized.code())
            .set_header(HEADER_WWW_AUTHENTICATE, VALUE_WWW_AUTHENTICATE)
            .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
            .set_body(body);
        let _: Result<(), ResponseError> = stream.try_send_response(resp).await;
    }

    /// Aggregates lock-free telemetry counters across all 32 stripes.
    ///
    /// # Returns
    ///
    /// - `SigningMetricsSnapshot` - Point-in-time counters snapshot.
    fn metrics(&self) -> SigningMetricsSnapshot {
        let Self { telemetry, .. } = self;
        let mut snap: SigningMetricsSnapshot = SigningMetricsSnapshot::default();
        for stripe in telemetry.iter() {
            snap.verified = snap
                .verified
                .saturating_add(stripe.verified.load(Ordering::Relaxed));
            snap.rejected_missing = snap
                .rejected_missing
                .saturating_add(stripe.rejected_missing.load(Ordering::Relaxed));
            snap.rejected_unknown_key = snap
                .rejected_unknown_key
                .saturating_add(stripe.rejected_unknown_key.load(Ordering::Relaxed));
            snap.rejected_expired = snap
                .rejected_expired
                .saturating_add(stripe.rejected_expired.load(Ordering::Relaxed));
            snap.rejected_replay = snap
                .rejected_replay
                .saturating_add(stripe.rejected_replay.load(Ordering::Relaxed));
            snap.rejected_signature = snap
                .rejected_signature
                .saturating_add(stripe.rejected_signature.load(Ordering::Relaxed));
            snap.bypassed = snap
                .bypassed
                .saturating_add(stripe.bypassed.load(Ordering::Relaxed));
        }
        snap
    }
}

/// Inherent implementation of [`SigningEngine`].
impl SigningEngine {
    /// Evaluates one HTTP request against this engine using the monotonic wall-clock anchor.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `SigningOutcome` - Verification or rejection outcome.
    #[inline]
    pub fn evaluate(&self, ctx: &mut Context) -> SigningOutcome {
        let Self { inner } = self;
        inner.evaluate_at(ctx, current_unix_secs())
    }

    /// Evaluates one HTTP request against this engine at an explicit Unix timestamp (in seconds).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `u64` - Evaluation Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `SigningOutcome` - Verification or rejection outcome.
    #[inline]
    pub fn evaluate_at(&self, ctx: &mut Context, now_secs: u64) -> SigningOutcome {
        let Self { inner } = self;
        inner.evaluate_at(ctx, now_secs)
    }

    /// Returns a point-in-time snapshot of all 32-stripe atomic telemetry counters.
    ///
    /// # Returns
    ///
    /// - `SigningMetricsSnapshot` - Aggregated telemetry counters.
    #[inline]
    pub fn metrics(&self) -> SigningMetricsSnapshot {
        let Self { inner } = self;
        inner.metrics()
    }

    /// Synchronously evaluates `ctx`, returning `true` if allowed and stashing rejection reason if blocked.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted (or in `Monitor` mode); `false` when blocking.
    #[inline(always)]
    pub(crate) fn try_enforce_sync(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let outcome: SigningOutcome = inner.evaluate_at(ctx, current_unix_secs());
        let allowed: bool = matches!(outcome, SigningOutcome::Verified | SigningOutcome::Bypassed)
            || inner.mode == SigningMode::Monitor;
        if allowed {
            return true;
        }
        set_attr_reuse(
            ctx,
            ATTR_SIGNING_REJECT_MAP_KEY,
            static_outcome_arc(outcome),
        );
        false
    }

    /// Emits a `401 Unauthorized` response onto `stream` for a blocked request.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane context.
    /// - `SigningOutcome` - Rejection classification.
    pub(crate) async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        outcome: SigningOutcome,
    ) {
        let Self { inner } = self;
        inner.send_rejection(stream, ctx, outcome).await;
    }
}

/// Inherent implementation of [`SigningPlugin`].
impl SigningPlugin {
    /// Compiles and validates a [`SigningConfig`] into a reusable [`SigningEngine`].
    ///
    /// # Arguments
    ///
    /// - `SigningConfig` - Raw signing configuration.
    ///
    /// # Returns
    ///
    /// - `Result<SigningEngine, SigningError>` - Compiled engine or validation error.
    pub fn compile(config: SigningConfig) -> Result<SigningEngine, SigningError> {
        if config.get_keys().is_empty() {
            return Err(SigningError::NoKeysConfigured);
        }
        if config.get_max_skew_secs() == 0 {
            return Err(SigningError::InvalidMaxSkew);
        }
        let key_id_header: String = config.get_key_id_header().trim().to_ascii_lowercase();
        let timestamp_header: String = config.get_timestamp_header().trim().to_ascii_lowercase();
        let nonce_header: String = config.get_nonce_header().trim().to_ascii_lowercase();
        let signature_header: String = config.get_signature_header().trim().to_ascii_lowercase();
        if key_id_header.is_empty()
            || timestamp_header.is_empty()
            || nonce_header.is_empty()
            || signature_header.is_empty()
        {
            return Err(SigningError::EmptyHeaderName);
        }
        let mut keys: HashMapXxHash3_64<String, CompiledKey> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for key in config.get_keys() {
            let kid: &str = key.get_key_id().trim();
            if kid.is_empty() {
                return Err(SigningError::EmptyKeyId);
            }
            if key.get_secret().is_empty() {
                return Err(SigningError::EmptyKeySecret);
            }
            if keys.contains_key(kid) {
                return Err(SigningError::DuplicateKeyId);
            }
            let compiled: CompiledKey = compile_hmac_key(key.get_secret(), key.get_expires_at());
            let _: Option<CompiledKey> = keys.insert(kid.to_owned(), compiled);
        }
        let mut signed_headers: Vec<String> = Vec::with_capacity(config.get_signed_headers().len());
        for hdr in config.get_signed_headers() {
            let lowered: String = hdr.trim().to_ascii_lowercase();
            if lowered.is_empty() {
                return Err(SigningError::EmptyHeaderName);
            }
            signed_headers.push(lowered);
        }
        let mut include_prefixes: Vec<String> =
            Vec::with_capacity(config.get_include_prefixes().len());
        for prefix in config.get_include_prefixes() {
            if prefix.trim().is_empty() {
                return Err(SigningError::EmptyPathPrefix);
            }
            include_prefixes.push(normalize_prefix(prefix));
        }
        let mut exempt_prefixes: Vec<String> =
            Vec::with_capacity(config.get_exempt_prefixes().len());
        for prefix in config.get_exempt_prefixes() {
            if prefix.trim().is_empty() {
                return Err(SigningError::EmptyPathPrefix);
            }
            exempt_prefixes.push(normalize_prefix(prefix));
        }
        let keys_small: Box<[(Box<str>, CompiledKey)]> = if keys.len() <= SMALL_KEY_LINEAR_LIMIT {
            keys.drain()
                .map(|(kid, compiled): (String, CompiledKey)| (kid.into_boxed_str(), compiled))
                .collect::<Vec<(Box<str>, CompiledKey)>>()
                .into_boxed_slice()
        } else {
            Box::new([])
        };
        let (include_mask, include_has_root, include_min_len): PrefixFilterMeta =
            build_prefix_filter(&include_prefixes);
        let (exempt_mask, exempt_has_root, exempt_min_len): PrefixFilterMeta =
            build_prefix_filter(&exempt_prefixes);
        let max_nonces_per_shard: usize =
            (config.get_max_nonces() / NONCE_SHARD_COUNT).max(MIN_NONCES_PER_SHARD);
        let nonce_shards: Box<[NonceShard; NONCE_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| NonceShard {
                map: RwLock::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
            }));
        let telemetry: Box<[SigningTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| SigningTelemetryStripe::default()));
        let inner: SigningEngineInner = SigningEngineInner {
            keys,
            keys_small,
            mode: config.get_mode(),
            key_id_header,
            timestamp_header,
            nonce_header,
            signature_header,
            signed_headers,
            include_prefixes,
            include_mask,
            include_has_root,
            include_min_len,
            exempt_prefixes,
            exempt_mask,
            exempt_has_root,
            exempt_min_len,
            method_mask: config.get_method_mask(),
            max_skew_secs: config.get_max_skew_secs(),
            max_nonces_per_shard,
            require_nonce: config.get_require_nonce(),
            nonce_shards,
            telemetry,
            wire_reject_missing: build_reject_wire(BODY_REJECT_MISSING),
            wire_reject_unknown_key: build_reject_wire(BODY_REJECT_UNKNOWN_KEY),
            wire_reject_expired: build_reject_wire(BODY_REJECT_EXPIRED),
            wire_reject_replay: build_reject_wire(BODY_REJECT_REPLAY),
            wire_reject_signature: build_reject_wire(BODY_REJECT_SIGNATURE),
        };
        Ok(SigningEngine {
            inner: Arc::new(inner),
        })
    }

    /// Initializes the process-wide [`SigningPlugin`] once before `server.run().await`.
    ///
    /// # Arguments
    ///
    /// - `SigningConfig` - Request-signing configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), SigningError>` - `Ok(())` on valid configuration, or validation error.
    pub fn init(config: SigningConfig) -> Result<(), SigningError> {
        let engine: SigningEngine = Self::compile(config)?;
        let _: Result<(), SigningEngine> = GLOBAL_SIGNING.set(engine);
        Ok(())
    }

    /// Reports whether the process-wide [`SigningPlugin`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`SigningPlugin::init`] succeeds.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_SIGNING.get().is_some()
    }

    /// Returns the process-wide [`SigningEngine`] handle when initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static SigningEngine>` - Shared engine handle if initialized.
    #[inline(always)]
    pub fn get() -> Option<&'static SigningEngine> {
        GLOBAL_SIGNING.get()
    }

    /// Returns a point-in-time telemetry snapshot from the process-wide engine.
    ///
    /// # Returns
    ///
    /// - `Option<SigningMetricsSnapshot>` - Telemetry snapshot when initialized.
    #[inline]
    pub fn metrics() -> Option<SigningMetricsSnapshot> {
        GLOBAL_SIGNING.get().map(SigningEngine::metrics)
    }

    /// Reads the verified [`SigningIdentity`] attached to `ctx`, if verification succeeded.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<SigningIdentity>` - Verified identity when present.
    #[inline]
    pub fn get_identity(ctx: &Context) -> Option<SigningIdentity> {
        find_attr_ref(ctx.get_attributes(), ATTR_SIGNING_IDENTITY_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SigningIdentity>())
            .cloned()
    }

    /// Reads the [`SigningOutcome`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<SigningOutcome>` - Recorded signing outcome when present.
    #[inline]
    pub fn get_outcome(ctx: &Context) -> Option<SigningOutcome> {
        find_attr_ref(ctx.get_attributes(), ATTR_SIGNING_OUTCOME_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SigningOutcome>())
            .copied()
    }

    /// Computes the FIPS 180-4 SHA-256 digest of `input`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn sha256(input: &[u8]) -> [u8; 32] {
        sha256_bytes(input)
    }

    /// Computes the RFC 2104 / RFC 4231 HMAC-SHA256 tag of `message` under `secret`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret key bytes.
    /// - `&[u8]` - Message payload bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn hmac_sha256(secret: &[u8], message: &[u8]) -> [u8; 32] {
        let compiled: CompiledKey = compile_hmac_key_cached(secret);
        let inner_words: [u32; 8] =
            sha256_finalize_words_contiguous(compiled.ipad_state, message, 64);
        hmac_finish_outer_words(compiled.opad_state, &inner_words)
    }

    /// Compares two byte slices in constant time without short-circuiting.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - First byte slice.
    /// - `&[u8]` - Second byte slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when lengths and every byte match identically.
    #[inline]
    pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
        constant_time_eq_bytes(left, right)
    }

    /// Returns the current Unix epoch timestamp in seconds from the monotonic anchor clock.
    ///
    /// # Returns
    ///
    /// - `u64` - Current Unix timestamp in seconds.
    #[inline]
    pub fn current_unix_secs() -> u64 {
        current_unix_secs()
    }

    /// Computes the canonical lowercase 64-hex HMAC-SHA256 signature for an outbound HTTP request.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret key bytes.
    /// - `&SigningInput<'_>` - Canonical request components to sign.
    ///
    /// # Returns
    ///
    /// - `String` - 64-character lowercase hexadecimal HMAC-SHA256 signature.
    pub fn sign_request(secret: &[u8], input: &SigningInput<'_>) -> String {
        let compiled: CompiledKey = compile_hmac_key_cached(secret);
        let body: &[u8] = input.get_body();
        let body_hex_buf: [u8; 64];
        let body_hex: &[u8; 64] = if body.is_empty() {
            EMPTY_BODY_SHA256_HEX
        } else {
            let body_digest: [u8; 32] = sha256_bytes(body);
            body_hex_buf = encode_hex_32(&body_digest);
            &body_hex_buf
        };
        let method_b: &[u8] = input.get_method().as_bytes();
        let path_b: &[u8] = input.get_path().as_bytes();
        let ts_b: &[u8] = input.get_timestamp().as_bytes();
        let nonce_b: &[u8] = input.get_nonce().as_bytes();
        let query: &[(&str, &str)] = input.get_query();
        let signed_hdrs: &[(&str, &str)] = input.get_signed_headers();
        let mut q_bytes_len: usize = 0;
        if query.len() <= STACK_QUERY_SORT_CAP {
            for (i, &(k, v)) in query.iter().enumerate() {
                if i > 0 {
                    q_bytes_len += 1;
                }
                q_bytes_len += k.len() + 1 + v.len();
            }
        }
        let mut hdr_bytes_len: usize = 0;
        for &(name, val) in signed_hdrs {
            hdr_bytes_len += name.trim().len() + 1 + val.trim().len() + 1;
        }
        let total_len: usize = method_b.len()
            + 1
            + path_b.len()
            + 1
            + q_bytes_len
            + 1
            + ts_b.len()
            + 1
            + nonce_b.len()
            + 1
            + hdr_bytes_len
            + 64;
        let inner_words: [u32; 8] =
            if query.len() <= STACK_QUERY_SORT_CAP && total_len <= STACK_CANONICAL_CAP {
                let mut stack: [MaybeUninit<u8>; STACK_CANONICAL_CAP] =
                    [const { MaybeUninit::uninit() }; STACK_CANONICAL_CAP];
                let mut q_stack: [(&str, &str); STACK_QUERY_SORT_CAP] =
                    [("", ""); STACK_QUERY_SORT_CAP];
                q_stack[..query.len()].copy_from_slice(query);
                if query.len() > 1 {
                    q_stack[..query.len()].sort_unstable();
                }
                let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                let mut pos: usize = 0;
                unsafe {
                    copy_nonoverlapping(method_b.as_ptr(), dst.add(pos), method_b.len());
                    pos += method_b.len();
                    dst.add(pos).write(b'\n');
                    pos += 1;
                    copy_nonoverlapping(path_b.as_ptr(), dst.add(pos), path_b.len());
                    pos += path_b.len();
                    dst.add(pos).write(b'\n');
                    pos += 1;
                    for (i, &(k, v)) in q_stack[..query.len()].iter().enumerate() {
                        if i > 0 {
                            dst.add(pos).write(b'&');
                            pos += 1;
                        }
                        copy_nonoverlapping(k.as_ptr(), dst.add(pos), k.len());
                        pos += k.len();
                        dst.add(pos).write(b'=');
                        pos += 1;
                        copy_nonoverlapping(v.as_ptr(), dst.add(pos), v.len());
                        pos += v.len();
                    }
                    dst.add(pos).write(b'\n');
                    pos += 1;
                    copy_nonoverlapping(ts_b.as_ptr(), dst.add(pos), ts_b.len());
                    pos += ts_b.len();
                    dst.add(pos).write(b'\n');
                    pos += 1;
                    copy_nonoverlapping(nonce_b.as_ptr(), dst.add(pos), nonce_b.len());
                    pos += nonce_b.len();
                    dst.add(pos).write(b'\n');
                    pos += 1;
                    for &(name, val) in signed_hdrs {
                        for &b in name.trim().as_bytes() {
                            dst.add(pos).write(b.to_ascii_lowercase());
                            pos += 1;
                        }
                        dst.add(pos).write(b':');
                        pos += 1;
                        let vb: &[u8] = val.trim().as_bytes();
                        copy_nonoverlapping(vb.as_ptr(), dst.add(pos), vb.len());
                        pos += vb.len();
                        dst.add(pos).write(b'\n');
                        pos += 1;
                    }
                    copy_nonoverlapping(body_hex.as_ptr(), dst.add(pos), 64);
                    pos += 64;
                    let canonical: &[u8] = from_raw_parts(dst.cast_const(), pos);
                    sha256_finalize_words_contiguous(compiled.ipad_state, canonical, 64)
                }
            } else {
                let mut inner: Sha256State = Sha256State::from_midstate(compiled.ipad_state, 64);
                inner.update(method_b);
                inner.update(BYTE_LF);
                inner.update(path_b);
                inner.update(BYTE_LF);
                if query.len() == 1 {
                    let (k, v): (&str, &str) = query[0];
                    inner.update(k.as_bytes());
                    inner.update(BYTE_EQ);
                    inner.update(v.as_bytes());
                } else if !query.is_empty() {
                    let mut sorted: Vec<(&str, &str)> = query.to_vec();
                    sorted.sort_unstable();
                    let mut first: bool = true;
                    for (k, v) in sorted {
                        if !first {
                            inner.update(BYTE_AMP);
                        }
                        first = false;
                        inner.update(k.as_bytes());
                        inner.update(BYTE_EQ);
                        inner.update(v.as_bytes());
                    }
                }
                inner.update(BYTE_LF);
                inner.update(ts_b);
                inner.update(BYTE_LF);
                inner.update(nonce_b);
                inner.update(BYTE_LF);
                for (name, val) in signed_hdrs {
                    feed_lowercased_ascii(name.trim(), &mut inner);
                    inner.update(BYTE_COLON);
                    inner.update(val.trim().as_bytes());
                    inner.update(BYTE_LF);
                }
                inner.update(body_hex);
                inner.finalize_words()
            };
        let mac: [u8; 32] = hmac_finish_outer_words(compiled.opad_state, &inner_words);
        let mac_hex: [u8; 64] = encode_hex_32(&mac);
        unsafe { String::from_utf8_unchecked(mac_hex.to_vec()) }
    }
}

/// Implements [`ServerHook`] for [`SigningRequestHook`].
impl ServerHook for SigningRequestHook {
    /// Constructs a per-request [`SigningRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously verifies request signatures with zero future allocation on permitted traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed; `None` when rejecting in `Block` mode.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = SigningPlugin::get() else {
            return Some(Status::Continue);
        };
        if engine.try_enforce_sync(ctx) {
            Some(Status::Continue)
        } else {
            None
        }
    }

    /// Emits a prebuilt `401 Unauthorized` response when request signature verification fails.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted, `Status::Reject` when blocked.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = SigningPlugin::get() else {
            return Status::Continue;
        };
        if let Some(outcome) = find_attr_ref(ctx.get_attributes(), ATTR_SIGNING_REJECT_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SigningOutcome>())
            .copied()
        {
            engine.send_rejection(stream, ctx, outcome).await;
            return Status::Reject;
        }
        if engine.try_enforce_sync(ctx) {
            return Status::Continue;
        }
        let outcome: SigningOutcome =
            find_attr_ref(ctx.get_attributes(), ATTR_SIGNING_REJECT_MAP_KEY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SigningOutcome>())
                .copied()
                .unwrap_or(SigningOutcome::RejectedSignature);
        engine.send_rejection(stream, ctx, outcome).await;
        Status::Reject
    }
}
