use super::*;

/// Inherent implementation of [`SecurityViolation`].
impl SecurityViolation {
    /// Maps this violation to its canonical HTTP status code.
    ///
    /// # Returns
    ///
    /// - `usize` - HTTP status code (`400`, `403`, `413`, `414`, or custom).
    pub fn status_code(&self) -> usize {
        match self {
            Self::BodyTooLarge => HttpStatus::PayloadTooLarge.code(),
            Self::UriTooLong => HttpStatus::URITooLong.code(),
            Self::InvalidHost | Self::PathTraversal => HttpStatus::BadRequest.code(),
            Self::CsrfInvalid => HttpStatus::Forbidden.code(),
            Self::Custom { status_code, .. } => *status_code,
        }
    }
}

/// Formatting for [`SecurityViolation`].
impl Display for SecurityViolation {
    /// Formats a human-readable description of the [`SecurityViolation`].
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
            Self::BodyTooLarge => f.write_str(MSG_BODY_TOO_LARGE),
            Self::UriTooLong => f.write_str(MSG_URI_TOO_LONG),
            Self::InvalidHost => f.write_str(MSG_INVALID_HOST),
            Self::PathTraversal => f.write_str(MSG_PATH_TRAVERSAL),
            Self::CsrfInvalid => f.write_str(MSG_CSRF_INVALID),
            Self::Custom { message, .. } => f.write_str(message),
        }
    }
}

/// Implements [`Error`] for [`SecurityViolation`].
impl Error for SecurityViolation {}

/// Default construction for [`SecurityHeadersConfig`].
impl Default for SecurityHeadersConfig {
    /// Constructs baseline modern HTTP security headers suitable for most services.
    fn default() -> Self {
        Self {
            hsts: Some(DEFAULT_HSTS_VALUE.to_owned()),
            content_security_policy: None,
            x_frame_options: Some(DEFAULT_X_FRAME_OPTIONS.to_owned()),
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_owned()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_owned()),
            permissions_policy: Some(DEFAULT_PERMISSIONS_POLICY.to_owned()),
            coop: Some(DEFAULT_COOP_VALUE.to_owned()),
            coep: None,
            corp: Some(DEFAULT_CORP_VALUE.to_owned()),
            remove_powered_by: true,
        }
    }
}

/// Inherent presets for [`SecurityHeadersConfig`].
impl SecurityHeadersConfig {
    /// Builds a strict browser-hardened header preset including strict CSP and COEP.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict security headers configuration.
    pub fn strict() -> Self {
        Self {
            hsts: Some(DEFAULT_HSTS_VALUE.to_owned()),
            content_security_policy: Some(DEFAULT_CSP_STRICT.to_owned()),
            x_frame_options: Some(DEFAULT_X_FRAME_OPTIONS.to_owned()),
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_owned()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_owned()),
            permissions_policy: Some(DEFAULT_PERMISSIONS_POLICY.to_owned()),
            coop: Some(DEFAULT_COOP_VALUE.to_owned()),
            coep: Some(DEFAULT_COEP_VALUE.to_owned()),
            corp: Some(DEFAULT_CORP_VALUE.to_owned()),
            remove_powered_by: true,
        }
    }

    /// Prebuilds a flat validated `(header_name, value)` vector for zero-overhead hot-path injection.
    ///
    /// # Returns
    ///
    /// - `Vec<(&'static str, String)>` - Compiled validated static header pairs.
    pub(crate) fn compile(&self) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = Vec::with_capacity(9);
        if let Some(val) = self.get_hsts()
            && is_valid_header_value(&val)
        {
            out.push((STRICT_TRANSPORT_SECURITY, val));
        }
        if let Some(val) = self.get_content_security_policy()
            && is_valid_header_value(&val)
        {
            out.push((CONTENT_SECURITY_POLICY, val));
        }
        if let Some(val) = self.get_x_frame_options()
            && is_valid_header_value(&val)
        {
            out.push((X_FRAME_OPTIONS, val));
        }
        if let Some(val) = self.get_x_content_type_options()
            && is_valid_header_value(&val)
        {
            out.push((X_CONTENT_TYPE_OPTIONS, val));
        }
        if let Some(val) = self.get_referrer_policy()
            && is_valid_header_value(&val)
        {
            out.push((REFERRER_POLICY, val));
        }
        if let Some(val) = self.get_permissions_policy()
            && is_valid_header_value(&val)
        {
            out.push((PERMISSIONS_POLICY, val));
        }
        if let Some(val) = self.get_coop()
            && is_valid_header_value(&val)
        {
            out.push((CROSS_ORIGIN_OPENER_POLICY, val));
        }
        if let Some(val) = self.get_coep()
            && is_valid_header_value(&val)
        {
            out.push((CROSS_ORIGIN_EMBEDDER_POLICY, val));
        }
        if let Some(val) = self.get_corp()
            && is_valid_header_value(&val)
        {
            out.push((CROSS_ORIGIN_RESOURCE_POLICY, val));
        }
        out
    }
}

/// Default construction for [`CsrfConfig`].
impl Default for CsrfConfig {
    /// Constructs a disabled [`CsrfConfig`] with standard cookie and header names.
    fn default() -> Self {
        Self {
            enabled: false,
            secret: Vec::new(),
            cookie_name: DEFAULT_CSRF_COOKIE_NAME.to_owned(),
            header_name: DEFAULT_CSRF_HEADER_NAME.to_owned(),
            exempt_paths: Vec::new(),
        }
    }
}

/// Inherent constructors for [`CsrfConfig`].
impl CsrfConfig {
    /// Builds an enabled [`CsrfConfig`] using `secret` for stateless HMAC-SHA256 signing.
    ///
    /// # Arguments
    ///
    /// - `S` - Secret key bytes convertible into `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Enabled CSRF configuration.
    pub fn enabled<S>(secret: S) -> Self
    where
        S: Into<Vec<u8>>,
    {
        Self {
            enabled: true,
            secret: secret.into(),
            cookie_name: DEFAULT_CSRF_COOKIE_NAME.to_owned(),
            header_name: DEFAULT_CSRF_HEADER_NAME.to_owned(),
            exempt_paths: Vec::new(),
        }
    }
}

/// Default construction for [`RequestGuardConfig`].
impl Default for RequestGuardConfig {
    /// Constructs a [`RequestGuardConfig`] blocking path traversal and oversized URIs.
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_SECURITY_MAX_BODY_BYTES,
            max_uri_bytes: DEFAULT_MAX_URI_BYTES,
            allowed_hosts: Vec::new(),
            block_path_traversal: true,
        }
    }
}

/// Inherent presets and builders for [`SecurityConfig`].
impl SecurityConfig {
    /// Builds a strict browser-hardened [`SecurityConfig`] preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict security configuration.
    pub fn strict() -> Self {
        Self {
            headers: SecurityHeadersConfig::strict(),
            csrf: CsrfConfig::default(),
            guard: RequestGuardConfig::default(),
        }
    }

    /// Sets the [`SecurityHeadersConfig`].
    ///
    /// # Arguments
    ///
    /// - `SecurityHeadersConfig` - Header settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_headers(mut self, headers: SecurityHeadersConfig) -> Self {
        self.set_headers(headers);
        self
    }

    /// Sets the [`CsrfConfig`].
    ///
    /// # Arguments
    ///
    /// - `CsrfConfig` - CSRF protection settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_csrf(mut self, csrf: CsrfConfig) -> Self {
        self.set_csrf(csrf);
        self
    }

    /// Sets the [`RequestGuardConfig`].
    ///
    /// # Arguments
    ///
    /// - `RequestGuardConfig` - Request guard settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_guard(mut self, guard: RequestGuardConfig) -> Self {
        self.set_guard(guard);
        self
    }
}

/// Inherent implementation of [`SecurityPlugin`].
impl SecurityPlugin {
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
        sha256_finalize_from_state(SHA256_INIT, data, 0)
    }

    /// Computes the RFC 4231 HMAC-SHA256 authentication code of `data` under `key`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret HMAC key bytes.
    /// - `&[u8]` - Message payload bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let pre: HmacSha256Key = precompute_hmac_sha256_key(key);
        hmac_sha256_with_key(&pre, data)
    }

    /// Compares two byte slices in constant time using 16-byte NEON/SSE2 SIMD XOR accumulation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - First byte slice.
    /// - `&[u8]` - Second byte slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` iff both slices have identical length and contents.
    #[inline]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        let len: usize = a.len();
        if len != b.len() {
            return false;
        }
        let ap: *const u8 = a.as_ptr();
        let bp: *const u8 = b.as_ptr();
        let mut idx: usize = 0;
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            unsafe {
                let mut acc: uint8x16_t = vdupq_n_u8(0);
                while idx + 16 < len {
                    let va: uint8x16_t = vld1q_u8(ap.add(idx));
                    let vb: uint8x16_t = vld1q_u8(bp.add(idx));
                    acc = vorrq_u8(acc, veorq_u8(va, vb));
                    idx += 16;
                }
                let tail: usize = len - 16;
                acc = vorrq_u8(
                    acc,
                    veorq_u8(vld1q_u8(ap.add(tail)), vld1q_u8(bp.add(tail))),
                );
                return vmaxvq_u8(acc) == 0;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
            unsafe {
                let mut acc: __m128i = _mm_setzero_si128();
                while idx + 16 < len {
                    let va: __m128i = _mm_loadu_si128(ap.add(idx).cast::<__m128i>());
                    let vb: __m128i = _mm_loadu_si128(bp.add(idx).cast::<__m128i>());
                    acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                    idx += 16;
                }
                let tail: usize = len - 16;
                let va: __m128i = _mm_loadu_si128(ap.add(tail).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(bp.add(tail).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                return _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_setzero_si128())) == 0xFFFF;
            }
        }
        if len >= 8 {
            let a0: u64 = unsafe { ap.cast::<u64>().read_unaligned() };
            let b0: u64 = unsafe { bp.cast::<u64>().read_unaligned() };
            let tail: usize = len - 8;
            let a1: u64 = unsafe { ap.add(tail).cast::<u64>().read_unaligned() };
            let b1: u64 = unsafe { bp.add(tail).cast::<u64>().read_unaligned() };
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        let mut diff: u8 = 0;
        while idx < len {
            diff |= a[idx] ^ b[idx];
            idx += 1;
        }
        diff == 0
    }

    /// Issues a stateless HMAC-SHA256 signed CSRF token `"<nonce>.<hex_mac>"`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Server-side CSRF HMAC secret.
    /// - `&str` - Caller-supplied unique nonce (must not contain `'.'`).
    ///
    /// # Returns
    ///
    /// - `String` - Signed CSRF token suitable for double-submit cookie and header transport.
    pub fn issue_csrf_token(secret: &[u8], nonce: &str) -> String {
        let mac: [u8; 32] = Self::hmac_sha256(secret, nonce.as_bytes());
        let sig_bytes: [u8; 64] = encode_hex_32_stack(&mac);
        let mut out: String = String::with_capacity(nonce.len() + 1 + sig_bytes.len());
        out.push_str(nonce);
        out.push('.');
        out.push_str(from_utf8(&sig_bytes).unwrap_or_default());
        out
    }

    /// Verifies a stateless HMAC-SHA256 signed CSRF token in constant time.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Server-side CSRF HMAC secret.
    /// - `&str` - Candidate CSRF token (`"<nonce>.<hex_mac>"`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the token signature is valid under `secret`.
    #[inline]
    pub fn verify_csrf_token(secret: &[u8], token: &str) -> bool {
        let Some((nonce, provided_sig)) = token.split_once('.') else {
            return false;
        };
        if nonce.is_empty() || provided_sig.len() != 64 {
            return false;
        }
        let expected_mac: [u8; 32] = Self::hmac_sha256(secret, nonce.as_bytes());
        let expected_sig: [u8; 64] = encode_hex_32_stack(&expected_mac);
        Self::constant_time_eq(provided_sig.as_bytes(), &expected_sig)
    }

    /// Detects raw or percent-encoded path traversal (`..`, `%2e%2e`), backslashes, or NUL bytes via 16-byte NEON/SSE2 SIMD scanning.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming URL path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a suspicious path-traversal sequence is present.
    #[inline]
    pub fn has_path_traversal(path: &str) -> bool {
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            unsafe {
                let vzero: uint8x16_t = vdupq_n_u8(0);
                let vdot: uint8x16_t = vdupq_n_u8(BYTE_DOT);
                let vpct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
                let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hit: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, vzero), vceqq_u8(chunk, vbs)),
                        vorrq_u8(vceqq_u8(chunk, vdot), vceqq_u8(chunk, vpct)),
                    );
                    if vmaxvq_u8(hit) != 0 {
                        let mut nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        while nibbles != 0 {
                            let k: usize = (nibbles.trailing_zeros() as usize) >> 2;
                            nibbles &= !(0xFu64 << (k * 4));
                            if is_traversal_trigger_at(bytes, idx + k) {
                                return true;
                            }
                        }
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let hit: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(tail, vzero), vceqq_u8(tail, vbs)),
                    vorrq_u8(vceqq_u8(tail, vdot), vceqq_u8(tail, vpct)),
                );
                if vmaxvq_u8(hit) != 0 {
                    let mut nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    while nibbles != 0 {
                        let k: usize = (nibbles.trailing_zeros() as usize) >> 2;
                        nibbles &= !(0xFu64 << (k * 4));
                        if is_traversal_trigger_at(bytes, tail_start + k) {
                            return true;
                        }
                    }
                }
                return false;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
            unsafe {
                let vzero: __m128i = _mm_setzero_si128();
                let vdot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
                let vpct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
                let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vzero), _mm_cmpeq_epi8(chunk, vbs)),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vdot), _mm_cmpeq_epi8(chunk, vpct)),
                    );
                    let mut mask: u32 = (_mm_movemask_epi8(hit) & 0xFFFF) as u32;
                    while mask != 0 {
                        let k: usize = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        if is_traversal_trigger_at(bytes, idx + k) {
                            return true;
                        }
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let hit: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vzero), _mm_cmpeq_epi8(tail, vbs)),
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vdot), _mm_cmpeq_epi8(tail, vpct)),
                );
                let mut mask: u32 = (_mm_movemask_epi8(hit) & 0xFFFF) as u32;
                while mask != 0 {
                    let k: usize = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    if is_traversal_trigger_at(bytes, tail_start + k) {
                        return true;
                    }
                }
                return false;
            }
        }
        if len >= 8 {
            let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
            let z0: u64 = w0.wrapping_sub(SWAR_LO_ONES) & !w0 & SWAR_HI_BITS;
            let xd0: u64 = w0 ^ SWAR_DOT;
            let hd0: u64 = xd0.wrapping_sub(SWAR_LO_ONES) & !xd0 & SWAR_HI_BITS;
            let xp0: u64 = w0 ^ SWAR_PERCENT;
            let hp0: u64 = xp0.wrapping_sub(SWAR_LO_ONES) & !xp0 & SWAR_HI_BITS;
            let xb0: u64 = w0 ^ SWAR_BACKSLASH;
            let hb0: u64 = xb0.wrapping_sub(SWAR_LO_ONES) & !xb0 & SWAR_HI_BITS;
            let mut hit0: u64 = (z0 | hd0) | (hp0 | hb0);
            while hit0 != 0 {
                let k: usize = (hit0.trailing_zeros() as usize) >> 3;
                hit0 &= !(0x80u64 << (k * 8));
                if is_traversal_trigger_at(bytes, k) {
                    return true;
                }
            }
            let tail_start: usize = len - 8;
            let w1: u64 =
                u64::from_le(unsafe { ptr.add(tail_start).cast::<u64>().read_unaligned() });
            let z1: u64 = w1.wrapping_sub(SWAR_LO_ONES) & !w1 & SWAR_HI_BITS;
            let xd1: u64 = w1 ^ SWAR_DOT;
            let hd1: u64 = xd1.wrapping_sub(SWAR_LO_ONES) & !xd1 & SWAR_HI_BITS;
            let xp1: u64 = w1 ^ SWAR_PERCENT;
            let hp1: u64 = xp1.wrapping_sub(SWAR_LO_ONES) & !xp1 & SWAR_HI_BITS;
            let xb1: u64 = w1 ^ SWAR_BACKSLASH;
            let hb1: u64 = xb1.wrapping_sub(SWAR_LO_ONES) & !xb1 & SWAR_HI_BITS;
            let mut hit1: u64 = (z1 | hd1) | (hp1 | hb1);
            while hit1 != 0 {
                let k: usize = (hit1.trailing_zeros() as usize) >> 3;
                hit1 &= !(0x80u64 << (k * 8));
                if is_traversal_trigger_at(bytes, tail_start + k) {
                    return true;
                }
            }
            return false;
        }
        let mut i: usize = 0;
        while i < len {
            let b: u8 = bytes[i];
            if (b == 0 || b == BYTE_BACKSLASH || b == BYTE_DOT || b == BYTE_PERCENT)
                && is_traversal_trigger_at(bytes, i)
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Compiles a standalone [`SecurityPlugin`] instance (useful for direct invocation or testing).
    ///
    /// # Arguments
    ///
    /// - `SecurityConfig` - Security headers, CSRF, and guard settings.
    /// - `Vec<Arc<dyn SecurityRule>>` - Additional custom security inspection rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled security engine.
    pub fn new(config: SecurityConfig, rules: Vec<Arc<dyn SecurityRule>>) -> Self {
        let compiled_headers: Vec<(&'static str, String)> = config.get_headers().compile();
        let remove_powered_by: bool = config.get_headers().get_remove_powered_by();
        let csrf_hmac_key: Option<HmacSha256Key> = if config.get_csrf().get_enabled() {
            Some(precompute_hmac_sha256_key(config.get_csrf().get_secret()))
        } else {
            None
        };
        let csrf_header_lower: String = config.get_csrf().get_header_name().to_ascii_lowercase();
        let csrf_cookie_name_valid: bool =
            is_valid_cookie_name(config.get_csrf().get_cookie_name());
        let mut allowed_host_mask: [u64; 4] = [0u64; 4];
        let mut allowed_host_len_mask: u64 = 0;
        let mut min_allowed_host_len: usize = usize::MAX;
        let mut max_allowed_host_len: usize = 0;
        for host in config.get_guard().get_allowed_hosts() {
            let hb: &[u8] = host.as_bytes();
            if hb.len() < 64 {
                allowed_host_len_mask |= 1u64 << hb.len();
            }
            if hb.len() < min_allowed_host_len {
                min_allowed_host_len = hb.len();
            }
            if hb.len() > max_allowed_host_len {
                max_allowed_host_len = hb.len();
            }
            if let Some(&b0) = hb.first() {
                mask256_set(&mut allowed_host_mask, b0.to_ascii_lowercase());
                mask256_set(&mut allowed_host_mask, b0.to_ascii_uppercase());
            }
        }
        let allowed_hosts_set: Option<HashSetXxHash3_64<String>> =
            if config.get_guard().get_allowed_hosts().len() > HASH_LOOKUP_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for host in config.get_guard().get_allowed_hosts() {
                    set.insert(host.to_ascii_lowercase());
                }
                Some(set)
            } else {
                None
            };
        let mut csrf_exempt_mask: [u64; 4] = [0u64; 4];
        let mut csrf_exempt_len_mask: u64 = 0;
        let mut min_csrf_exempt_len: usize = usize::MAX;
        let mut max_csrf_exempt_len: usize = 0;
        for exempt in config.get_csrf().get_exempt_paths() {
            let pb: &[u8] = exempt.as_bytes();
            if pb.len() < 64 {
                csrf_exempt_len_mask |= 1u64 << pb.len();
            }
            if pb.len() < min_csrf_exempt_len {
                min_csrf_exempt_len = pb.len();
            }
            if pb.len() > max_csrf_exempt_len {
                max_csrf_exempt_len = pb.len();
            }
            if pb.len() >= 2 {
                mask256_set(&mut csrf_exempt_mask, pb[1]);
            }
        }
        let csrf_exempt_set: Option<HashSetXxHash3_64<String>> =
            if config.get_csrf().get_exempt_paths().len() > HASH_LOOKUP_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for exempt in config.get_csrf().get_exempt_paths() {
                    set.insert(exempt.clone());
                }
                Some(set)
            } else {
                None
            };
        let wire_reject_400: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_400, &compiled_headers);
        let wire_reject_403: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_403, &compiled_headers);
        let wire_reject_413: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_413, &compiled_headers);
        let wire_reject_414: Arc<[u8]> =
            build_frozen_reject_wire(WIRE_STATUS_414, &compiled_headers);
        Self {
            config,
            compiled_headers: Arc::from(compiled_headers),
            rules: Arc::from(rules),
            csrf_hmac_key,
            csrf_header_lower,
            csrf_cookie_name_valid,
            remove_powered_by,
            allowed_hosts_set,
            allowed_host_mask,
            allowed_host_len_mask,
            min_allowed_host_len,
            max_allowed_host_len,
            csrf_exempt_set,
            csrf_exempt_mask,
            csrf_exempt_len_mask,
            min_csrf_exempt_len,
            max_csrf_exempt_len,
            wire_reject_400,
            wire_reject_403,
            wire_reject_413,
            wire_reject_414,
        }
    }

    /// Initializes the global [`SecurityPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `SecurityConfig` - Security hardening configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: SecurityConfig) -> &'static Self {
        Self::init_with_rules(config, Vec::new())
    }

    /// Initializes the global [`SecurityPlugin`] once with `config` and custom [`SecurityRule`] hooks.
    ///
    /// # Arguments
    ///
    /// - `SecurityConfig` - Security hardening configuration.
    /// - `Vec<Arc<dyn SecurityRule>>` - Custom request security rules.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_with_rules(
        config: SecurityConfig,
        rules: Vec<Arc<dyn SecurityRule>>,
    ) -> &'static Self {
        SECURITY_PLUGIN.get_or_init(|| Self::new(config, rules))
    }

    /// Returns the initialized global [`SecurityPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        SECURITY_PLUGIN.get()
    }

    /// Returns the active [`SecurityConfig`].
    ///
    /// # Returns
    ///
    /// - `&SecurityConfig` - Active configuration.
    pub fn get_config(&self) -> &SecurityConfig {
        let Self { config, .. } = self;
        config
    }

    /// Evaluates request guards, double-submit HMAC CSRF protection, and custom rules on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Result<(), SecurityViolation>` - `Ok(())` when all checks pass.
    pub fn inspect_request(&self, ctx: &Context) -> Result<(), SecurityViolation> {
        let Self {
            config,
            rules,
            csrf_hmac_key,
            csrf_header_lower,
            csrf_cookie_name_valid,
            allowed_hosts_set,
            allowed_host_mask,
            allowed_host_len_mask,
            min_allowed_host_len,
            max_allowed_host_len,
            csrf_exempt_set,
            csrf_exempt_mask,
            csrf_exempt_len_mask,
            min_csrf_exempt_len,
            max_csrf_exempt_len,
            ..
        } = self;
        let guard: &RequestGuardConfig = config.get_guard();
        let request: &Request = ctx.get_request();
        let path: &str = request.get_path();
        if guard.get_max_uri_bytes() > 0 && path.len() > guard.get_max_uri_bytes() {
            return Err(SecurityViolation::UriTooLong);
        }
        if guard.get_max_body_bytes() > 0 && request.get_body().len() > guard.get_max_body_bytes() {
            return Err(SecurityViolation::BodyTooLarge);
        }
        if guard.get_block_path_traversal() && SecurityPlugin::has_path_traversal(path) {
            return Err(SecurityViolation::PathTraversal);
        }
        let need_host: bool = !guard.get_allowed_hosts().is_empty();
        let csrf: &CsrfConfig = config.get_csrf();
        let csrf_key: Option<&HmacSha256Key> = if let Some(pre) = csrf_hmac_key
            && !is_csrf_safe_method(request.get_method())
        {
            let pb: &[u8] = path.as_bytes();
            let plen: usize = pb.len();
            let is_exempt: bool = plen >= *min_csrf_exempt_len
                && plen <= *max_csrf_exempt_len
                && (plen >= 64 || ((csrf_exempt_len_mask >> plen) & 1) != 0)
                && (plen < 2 || mask256_contains(csrf_exempt_mask, pb[1]))
                && match csrf_exempt_set {
                    Some(set) => set.contains(path),
                    None => csrf
                        .get_exempt_paths()
                        .iter()
                        .any(|exempt: &String| exempt.len() == plen && exempt.as_bytes() == pb),
                };
            if is_exempt { None } else { Some(pre) }
        } else {
            None
        };
        let need_csrf: bool = csrf_key.is_some();
        let scanned: ScannedSecurityHeaders<'_> = if need_host || need_csrf {
            scan_security_headers(request, need_host, need_csrf, csrf_header_lower)
        } else {
            ScannedSecurityHeaders::default()
        };
        if need_host {
            let host_ok: bool = scanned.host.is_some_and(|incoming: &str| {
                let trimmed: &str = incoming.trim();
                let bytes: &[u8] = trimmed.as_bytes();
                let blen: usize = bytes.len();
                if blen < *min_allowed_host_len
                    || blen > *max_allowed_host_len
                    || (blen < 64 && ((allowed_host_len_mask >> blen) & 1) == 0)
                {
                    return false;
                }
                if let Some(&b0) = bytes.first()
                    && !mask256_contains(allowed_host_mask, b0)
                {
                    return false;
                }
                if let Some(host_set) = allowed_hosts_set {
                    if !has_ascii_uppercase_simd(bytes) {
                        return host_set.contains(trimmed);
                    }
                    if blen <= STACK_HOST_LOWER_LEN {
                        let mut lower: MaybeUninit<[u8; STACK_HOST_LOWER_LEN]> =
                            MaybeUninit::uninit();
                        let dst: *mut u8 = lower.as_mut_ptr().cast::<u8>();
                        // SAFETY: `trimmed` is valid UTF-8 and ASCII lowercasing preserves UTF-8 validity.
                        let lower_str: &str = unsafe {
                            lowercase_ascii_into_ptr(bytes, dst);
                            from_utf8_unchecked(from_raw_parts(dst.cast_const(), blen))
                        };
                        return host_set.contains(lower_str);
                    }
                    return host_set.contains(&trimmed.to_ascii_lowercase());
                }
                guard.get_allowed_hosts().iter().any(|allowed: &String| {
                    allowed.len() == blen
                        && (allowed.as_bytes() == bytes || allowed.eq_ignore_ascii_case(trimmed))
                })
            });
            if !host_ok {
                return Err(SecurityViolation::InvalidHost);
            }
        }
        if let Some(pre) = csrf_key {
            let Some(header_token) = scanned.csrf_header else {
                return Err(SecurityViolation::CsrfInvalid);
            };
            let Some(raw_cookie) = scanned.cookie else {
                return Err(SecurityViolation::CsrfInvalid);
            };
            let Some(cookie_token) =
                find_cookie_value(raw_cookie, csrf.get_cookie_name(), *csrf_cookie_name_valid)
            else {
                return Err(SecurityViolation::CsrfInvalid);
            };
            if !SecurityPlugin::constant_time_eq(header_token.as_bytes(), cookie_token.as_bytes()) {
                return Err(SecurityViolation::CsrfInvalid);
            }
            if !verify_csrf_token_with_key(pre, header_token) {
                return Err(SecurityViolation::CsrfInvalid);
            }
        }
        for rule in rules.iter() {
            rule.inspect(ctx)?;
        }
        Ok(())
    }

    /// Applies prebuilt validated security headers onto `response` and optionally strips `X-Powered-By`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    #[inline]
    pub fn apply_headers(&self, response: &mut Response) {
        let Self {
            compiled_headers,
            remove_powered_by,
            ..
        } = self;
        let headers_slice: &[(&'static str, String)] = compiled_headers.as_ref();
        let resp_headers: &ResponseHeaders = response.get_headers();
        if resp_headers.is_empty() {
            response.set_headers_batch(headers_slice);
            return;
        }
        if resp_headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut present_mask: u16 = 0;
            let mut has_powered_by: bool = false;
            let xpb_bytes: &[u8] = X_POWERED_BY.as_bytes();
            let xpb_len: usize = xpb_bytes.len();
            for existing_key in resp_headers.keys() {
                let kb: &[u8] = existing_key.as_bytes();
                let klen: usize = kb.len();
                if *remove_powered_by && klen == xpb_len && kb == xpb_bytes {
                    has_powered_by = true;
                    continue;
                }
                for (bit_idx, (name, _)) in headers_slice.iter().enumerate() {
                    let nb: &[u8] = name.as_bytes();
                    if klen == nb.len() && kb == nb {
                        present_mask |= 1u16 << bit_idx;
                        break;
                    }
                }
            }
            let all_mask: u16 = (1u16 << headers_slice.len()) - 1;
            if present_mask != all_mask {
                let mut missing: [(&str, &str); 9] = [("", ""); 9];
                let mut missing_len: usize = 0;
                for (bit_idx, (name, value)) in headers_slice.iter().enumerate() {
                    if (present_mask & (1u16 << bit_idx)) == 0 {
                        missing[missing_len] = (*name, value.as_str());
                        missing_len += 1;
                    }
                }
                response.set_headers_batch(&missing[..missing_len]);
            }
            if has_powered_by {
                let _: Option<VecDeque<String>> = response.get_mut_headers().remove(X_POWERED_BY);
            }
            return;
        }
        let mut missing: [(&str, &str); 9] = [("", ""); 9];
        let mut missing_len: usize = 0;
        for (name, value) in headers_slice {
            if !resp_headers.contains_key(*name) {
                missing[missing_len] = (*name, value.as_str());
                missing_len += 1;
            }
        }
        if missing_len > 0 {
            response.set_headers_batch(&missing[..missing_len]);
        }
        if *remove_powered_by {
            let _: Option<VecDeque<String>> = response.get_mut_headers().remove(X_POWERED_BY);
        }
    }

    /// Returns a cloned handle to the pre-baked frozen HTTP/1.1 violation wire buffer for `status_code`, if standard.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP violation status code.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<[u8]>>` - Frozen HTTP/1.1 wire bytes for `400`/`403`/`413`/`414`.
    #[inline(always)]
    pub(crate) fn frozen_reject_wire(&self, status_code: usize) -> Option<Arc<[u8]>> {
        let Self {
            wire_reject_400,
            wire_reject_403,
            wire_reject_413,
            wire_reject_414,
            ..
        } = self;
        match status_code {
            400 => Some(Arc::clone(wire_reject_400)),
            403 => Some(Arc::clone(wire_reject_403)),
            413 => Some(Arc::clone(wire_reject_413)),
            414 => Some(Arc::clone(wire_reject_414)),
            _ => None,
        }
    }

    /// Evaluates request security synchronously against this plugin instance for hook dispatch.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when permitted; `None` when a rejection was staged.
    #[inline(always)]
    pub(crate) fn handle_request_sync_with(&self, ctx: &mut Context) -> Option<Status> {
        if let Err(violation) = self.inspect_request(ctx) {
            let status_code: usize = violation.status_code();
            if ctx.get_request().get_version().is_http1_1()
                && ctx.get_response().get_headers().is_empty()
                && let Some(wire) = self.frozen_reject_wire(status_code)
            {
                store_security_reject_pending(ctx, Some(wire));
                return None;
            }
            let response: &mut Response = ctx.get_mut_response();
            self.apply_headers(response);
            response.set_status_code(status_code).set_body(Vec::new());
            store_security_reject_pending(ctx, None);
            return None;
        }
        self.apply_headers(ctx.get_mut_response());
        Some(Status::Continue)
    }

    /// Completes asynchronous request security enforcement against this plugin instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted; `Status::Reject` after sending an error response.
    pub(crate) async fn handle_request_async_with(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if let Some(wire_opt) = take_security_reject_pending(ctx) {
            if let Some(wire) = wire_opt {
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                return Status::Reject;
            }
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        if let Err(violation) = self.inspect_request(ctx) {
            let status_code: usize = violation.status_code();
            if ctx.get_request().get_version().is_http1_1()
                && ctx.get_response().get_headers().is_empty()
                && let Some(wire) = self.frozen_reject_wire(status_code)
            {
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
                return Status::Reject;
            }
            self.apply_headers(ctx.get_mut_response());
            ctx.get_mut_response()
                .set_status_code(status_code)
                .set_body(Vec::new());
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        self.apply_headers(ctx.get_mut_response());
        Status::Continue
    }

    /// Ensures security headers are present on `response` in O(1) when already seeded by [`SecurityRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    #[inline]
    pub(crate) fn ensure_response_headers(&self, response: &mut Response) {
        let Self {
            compiled_headers,
            remove_powered_by,
            ..
        } = self;
        let headers_slice: &[(&'static str, String)] = compiled_headers.as_ref();
        let resp_headers: &ResponseHeaders = response.get_headers();
        if headers_slice.is_empty() {
            if *remove_powered_by && !resp_headers.is_empty() {
                let _: Option<VecDeque<String>> = response.get_mut_headers().remove(X_POWERED_BY);
            }
            return;
        }
        if resp_headers.is_empty() {
            response.set_headers_batch(headers_slice);
            return;
        }
        let first_name: &str = headers_slice[0].0;
        let last_name: &str = headers_slice[headers_slice.len() - 1].0;
        if resp_headers.len() >= headers_slice.len() {
            if resp_headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                let first_bytes: &[u8] = first_name.as_bytes();
                let last_bytes: &[u8] = last_name.as_bytes();
                let xpb_bytes: &[u8] = X_POWERED_BY.as_bytes();
                let check_last: bool = headers_slice.len() > 1;
                let check_xpb: bool =
                    *remove_powered_by && resp_headers.len() > headers_slice.len();
                let mut has_first: bool = false;
                let mut has_last: bool = !check_last;
                let mut has_xpb: bool = false;
                for k in resp_headers.keys() {
                    let kb: &[u8] = k.as_bytes();
                    let klen: usize = kb.len();
                    if klen == first_bytes.len() && kb == first_bytes {
                        has_first = true;
                        if has_last && !check_xpb {
                            return;
                        }
                    } else if check_last && klen == last_bytes.len() && kb == last_bytes {
                        has_last = true;
                        if has_first && !check_xpb {
                            return;
                        }
                    } else if check_xpb && klen == xpb_bytes.len() && kb == xpb_bytes {
                        has_xpb = true;
                    }
                }
                if has_first && has_last {
                    if has_xpb {
                        let _: Option<VecDeque<String>> =
                            response.get_mut_headers().remove(X_POWERED_BY);
                    }
                    return;
                }
            } else if resp_headers_contains_key(resp_headers, first_name)
                && (headers_slice.len() == 1 || resp_headers_contains_key(resp_headers, last_name))
            {
                if *remove_powered_by
                    && resp_headers.len() > headers_slice.len()
                    && resp_headers_contains_key(resp_headers, X_POWERED_BY)
                {
                    let _: Option<VecDeque<String>> =
                        response.get_mut_headers().remove(X_POWERED_BY);
                }
                return;
            }
        }
        self.apply_headers(response);
    }
}

/// Implements [`ServerHook`] for [`SecurityRequestHook`].
impl ServerHook for SecurityRequestHook {
    /// Constructs a per-request [`SecurityRequestHook`].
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

    /// Synchronously enforces request security guards and seeds response headers when admitted.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured or permitted, or `None` on violation.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = SecurityPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.handle_request_sync_with(ctx)
    }

    /// Enforces request security guards, CSRF validation, and custom rules, and seeds response security headers.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted; `Status::Reject` after sending an error response on violation.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = SecurityPlugin::get() else {
            return Status::Continue;
        };
        plugin.handle_request_async_with(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`SecurityResponseHook`].
impl ServerHook for SecurityResponseHook {
    /// Constructs a per-response [`SecurityResponseHook`].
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

    /// Synchronously ensures configured security headers remain present and removes `X-Powered-By`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = SecurityPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.ensure_response_headers(ctx.get_mut_response());
        Some(Status::Continue)
    }

    /// Ensures configured security headers remain present and removes `X-Powered-By`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
