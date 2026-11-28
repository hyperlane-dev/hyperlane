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
            let hashed: [u8; 32] = sha256(key);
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
        let Self {
            inner_state,
            outer_state,
        } = *self;
        let inner_hash: [u8; 32] = sha256_finish_from(inner_state, 64, data);
        let mut outer_block: [u8; 64] = [0u8; 64];
        outer_block[..32].copy_from_slice(&inner_hash);
        outer_block[32] = 0x80;
        outer_block[62] = 0x03;
        let mut state: [u32; 8] = outer_state;
        sha256_compress(&mut state, &outer_block);
        let mut out: [u8; 32] = [0u8; 32];
        out[0..4].copy_from_slice(&state[0].to_be_bytes());
        out[4..8].copy_from_slice(&state[1].to_be_bytes());
        out[8..12].copy_from_slice(&state[2].to_be_bytes());
        out[12..16].copy_from_slice(&state[3].to_be_bytes());
        out[16..20].copy_from_slice(&state[4].to_be_bytes());
        out[20..24].copy_from_slice(&state[5].to_be_bytes());
        out[24..28].copy_from_slice(&state[6].to_be_bytes());
        out[28..32].copy_from_slice(&state[7].to_be_bytes());
        out
    }
}

/// Stack-backed JSON serialization buffer implementation.
impl StackJsonBuf {
    /// Creates an empty [`StackJsonBuf`] without heap allocation.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty stack buffer.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            stack: [0u8; JWT_STACK_PAYLOAD_CAP],
            len: 0,
            heap: None,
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
            None => &stack[..*len],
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
        let Self { stack, len, heap } = self;
        if let Some(vec) = heap {
            vec.extend_from_slice(buf);
            return Ok(buf.len());
        }
        let next_len: usize = len.saturating_add(buf.len());
        if next_len <= stack.len() {
            stack[*len..next_len].copy_from_slice(buf);
            *len = next_len;
        } else {
            let mut vec: Vec<u8> = Vec::with_capacity(next_len);
            vec.extend_from_slice(&stack[..*len]);
            vec.extend_from_slice(buf);
            *heap = Some(vec);
        }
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
        let now: u64 = auth_now_secs();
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
            default_kid: None,
            default_header_b64: DEFAULT_HS256_HEADER_B64.to_owned(),
            keyring: hash_map_xx_hash3_64(),
            keyring_hmac: hash_map_xx_hash3_64(),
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
            keyring,
            keyring_hmac,
            ..
        } = &mut self;
        let kid_str: String = kid.into();
        let secret_bytes: Vec<u8> = secret.into();
        let precomputed: HmacSha256Key = HmacSha256Key::new(&secret_bytes);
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
            default_header_b64,
            keyring,
            keyring_hmac,
            ..
        } = &mut self;
        let kid_str: String = kid.into();
        if !keyring.contains_key(&kid_str) {
            keyring.insert(kid_str.clone(), default_secret.clone());
            keyring_hmac.insert(kid_str.clone(), *default_hmac);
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
            default_hmac,
            default_kid,
            default_header_b64,
            keyring_hmac,
            ..
        } = self;
        let mut claims_buf: StackJsonBuf = StackJsonBuf::new();
        to_writer(&mut claims_buf, claims).map_err(|_| AuthError::InvalidCredentials)?;
        let claims_json: &[u8] = claims_buf.as_slice();
        let claims_b64_len: usize = (claims_json.len() * 4).div_ceil(3);
        let total_len: usize = default_header_b64.len() + 1 + claims_b64_len + 1 + HMAC_SIG_B64_LEN;
        let mut token_bytes: Vec<u8> = Vec::with_capacity(total_len);
        token_bytes.extend_from_slice(default_header_b64.as_bytes());
        token_bytes.push(b'.');
        base64url_encode_into(claims_json, &mut token_bytes);
        let hmac_key: &HmacSha256Key = match default_kid {
            Some(kid) => keyring_hmac.get(kid).unwrap_or(default_hmac),
            None => default_hmac,
        };
        let mac: [u8; 32] = hmac_key.mac(&token_bytes);
        token_bytes.push(b'.');
        base64url_encode_into(&mac, &mut token_bytes);
        String::from_utf8(token_bytes).map_err(|_| AuthError::InvalidCredentials)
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
        let Self {
            default_hmac,
            default_kid,
            default_header_b64,
            keyring_hmac,
            leeway_secs,
            required_issuer,
            required_audience,
            ..
        } = self;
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
        let hmac_key: &HmacSha256Key = if header_b64 == default_header_b64.as_str() {
            match default_kid {
                Some(kid) => keyring_hmac.get(kid).ok_or(AuthError::InvalidCredentials)?,
                None => default_hmac,
            }
        } else if header_b64 == DEFAULT_HS256_HEADER_B64 {
            default_hmac
        } else {
            let trimmed_hdr: &[u8] = header_b64.trim_end_matches('=').as_bytes();
            let decoded_hdr_len: usize = (trimmed_hdr.len() * 3) / 4;
            let mut hdr_stack: [u8; JWT_STACK_HEADER_CAP] = [0u8; JWT_STACK_HEADER_CAP];
            let hdr_heap: Vec<u8>;
            let hdr_slice: &[u8] = if decoded_hdr_len <= JWT_STACK_HEADER_CAP {
                let written: usize =
                    decode_base64_into(trimmed_hdr, &BASE64URL_DECODE_TABLE, &mut hdr_stack)
                        .ok_or(AuthError::InvalidCredentials)?;
                &hdr_stack[..written]
            } else {
                hdr_heap = base64url_decode(header_b64).ok_or(AuthError::InvalidCredentials)?;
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
        let provided_sig: [u8; 32] =
            decode_base64url_32(sig_b64).ok_or(AuthError::InvalidCredentials)?;
        let signed_len: usize = header_b64.len() + 1 + payload_b64.len();
        let expected_mac: [u8; 32] = hmac_key.mac(&token.as_bytes()[..signed_len]);
        if !constant_time_eq(&provided_sig, &expected_mac) {
            return Err(AuthError::InvalidCredentials);
        }
        let trimmed_payload: &[u8] = payload_b64.trim_end_matches('=').as_bytes();
        let decoded_payload_len: usize = (trimmed_payload.len() * 3) / 4;
        let mut payload_stack: [u8; JWT_STACK_PAYLOAD_CAP] = [0u8; JWT_STACK_PAYLOAD_CAP];
        let payload_heap: Vec<u8>;
        let payload_slice: &[u8] = if decoded_payload_len <= JWT_STACK_PAYLOAD_CAP {
            let written: usize =
                decode_base64_into(trimmed_payload, &BASE64URL_DECODE_TABLE, &mut payload_stack)
                    .ok_or(AuthError::InvalidCredentials)?;
            &payload_stack[..written]
        } else {
            payload_heap = base64url_decode(payload_b64).ok_or(AuthError::InvalidCredentials)?;
            &payload_heap
        };
        let claims: JwtClaims =
            from_slice(payload_slice).map_err(|_| AuthError::InvalidCredentials)?;
        let JwtClaims {
            iss, aud, exp, nbf, ..
        } = &claims;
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
        self.decode_at(token, auth_now_secs())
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
        let Self { codec } = self;
        Box::pin(async move {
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
        })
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
        let Self { entries, .. } = &mut self;
        entries.push((
            api_key.into().into_bytes(),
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
        let Self {
            header_name,
            entries,
        } = self;
        Box::pin(async move {
            match request_header_back(ctx.get_request(), header_name) {
                None => Err(AuthError::MissingCredentials),
                Some(candidate) => {
                    let candidate_bytes: &[u8] = candidate.trim().as_bytes();
                    let mut matched_idx: Option<usize> = None;
                    for (idx, (secret, _, _)) in entries.iter().enumerate() {
                        if constant_time_eq(candidate_bytes, secret) {
                            matched_idx = Some(idx);
                        }
                    }
                    match matched_idx {
                        Some(idx) => {
                            let (_, subject, roles): &(Vec<u8>, String, Vec<String>) =
                                &entries[idx];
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
        })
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
            users: hash_map_xx_hash3_64(),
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
        let Self { users } = self;
        Box::pin(async move {
            match request_header_back(ctx.get_request(), AUTHORIZATION) {
                None => Err(AuthError::MissingCredentials),
                Some(header) => match strip_auth_scheme(header, PREFIX_BASIC) {
                    None => Err(AuthError::MissingCredentials),
                    Some(encoded) => {
                        let trimmed_b64: &[u8] = encoded.trim_end_matches('=').as_bytes();
                        let decoded_len: usize = (trimmed_b64.len() * 3) / 4;
                        let mut stack_buf: [u8; BASIC_STACK_CAP] = [0u8; BASIC_STACK_CAP];
                        let heap_buf: Vec<u8>;
                        let raw_opt: Option<&[u8]> = if decoded_len <= BASIC_STACK_CAP {
                            decode_base64_into(
                                trimmed_b64,
                                &BASE64_STD_DECODE_TABLE,
                                &mut stack_buf,
                            )
                            .map(|written: usize| &stack_buf[..written])
                        } else if let Some(buf) = base64_decode(encoded) {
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
                                        if constant_time_eq(pass.as_bytes(), expected_pass) =>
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
        })
    }
}

/// Inherent implementation of [`CompositeAuthenticator`].
impl CompositeAuthenticator {
    /// Creates a [`CompositeAuthenticator`] chaining `chain` in priority order.
    ///
    /// # Arguments
    ///
    /// - `Vec<SharedAuthenticator>` - Ordered list of authenticators.
    ///
    /// # Returns
    ///
    /// - `Self` - Composite authenticator.
    pub fn new(chain: Vec<SharedAuthenticator>) -> Self {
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
                match auth.authenticate(ctx).await {
                    Ok(principal) => return Ok(principal),
                    Err(AuthError::MissingCredentials) => {}
                    Err(err) => last_err = err,
                }
            }
            Err(last_err)
        })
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
    /// Initializes the global [`AuthPlugin`] once with `config` and `authenticator`.
    ///
    /// # Arguments
    ///
    /// - `AuthConfig` - Path-exclusion and RBAC policy.
    /// - `SharedAuthenticator` - Pluggable authenticator implementation.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: AuthConfig, authenticator: SharedAuthenticator) -> &'static Self {
        AUTH_PLUGIN.get_or_init(|| {
            let exempt_set: Option<HashSetXxHash3_64<String>> =
                if config.get_exempt_paths().len() > EXEMPT_SET_THRESHOLD {
                    let mut set: HashSetXxHash3_64<String> = hash_set_xx_hash3_64();
                    for path in config.get_exempt_paths() {
                        set.insert(path.clone());
                    }
                    Some(set)
                } else {
                    None
                };
            Self {
                config,
                authenticator,
                exempt_set,
            }
        })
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

    /// Returns the active [`SharedAuthenticator`].
    ///
    /// # Returns
    ///
    /// - `&SharedAuthenticator` - Active authenticator.
    #[inline(always)]
    pub fn get_authenticator(&self) -> &SharedAuthenticator {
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
            config, exempt_set, ..
        } = self;
        if let Some(set) = exempt_set {
            return set.contains(path);
        }
        let exempt: &[String] = config.get_exempt_paths().as_slice();
        if exempt.is_empty() {
            return false;
        }
        exempt.iter().any(|item: &String| item.as_str() == path)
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
        ctx.try_get_attribute(ATTR_AUTH_PRINCIPAL)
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
    pub fn is_authorized(&self, principal: &AuthPrincipal) -> bool {
        let required: &Vec<String> = self.get_config().get_required_roles();
        if required.is_empty() {
            return true;
        }
        if self.get_config().get_require_all_roles() {
            required
                .iter()
                .all(|role: &String| principal.has_role(role))
        } else {
            required
                .iter()
                .any(|role: &String| principal.has_role(role))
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
        let path: &str = ctx.get_request().get_path();
        if plugin.is_exempt_path(path) {
            return Status::Continue;
        }
        match plugin.get_authenticator().authenticate(ctx).await {
            Ok(principal) => {
                if !plugin.is_authorized(&principal) {
                    ctx.get_mut_response()
                        .set_status_code(HttpStatus::Forbidden.code())
                        .set_body(Vec::new());
                    let wire: ResponseData = ctx.get_mut_response().build();
                    let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                    return Status::Reject;
                }
                ctx.set_attribute(ATTR_AUTH_PRINCIPAL, principal);
                Status::Continue
            }
            Err(AuthError::Forbidden) => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Forbidden.code())
                    .set_body(Vec::new());
                let wire: ResponseData = ctx.get_mut_response().build();
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                Status::Reject
            }
            Err(_) => {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Unauthorized.code())
                    .set_header(WWW_AUTHENTICATE, plugin.get_config().get_www_authenticate())
                    .set_body(Vec::new());
                let wire: ResponseData = ctx.get_mut_response().build();
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                Status::Reject
            }
        }
    }
}
