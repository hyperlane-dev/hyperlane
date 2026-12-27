use super::*;

/// Implements [`Display`] for [`HttpDigestError`].
impl Display for HttpDigestError {
    /// Formats a human-readable description of this HTTP digest error.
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
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidBodyBounds => formatter.write_str(ERR_INVALID_BODY_BOUNDS),
            Self::ZeroMaxBodyBytes => formatter.write_str(ERR_ZERO_MAX_BODY),
            Self::MalformedDigest => formatter.write_str(ERR_MALFORMED_DIGEST),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`HttpDigestError`].
impl Error for HttpDigestError {}

/// Helper methods for [`DigestAlgorithm`].
impl DigestAlgorithm {
    /// Returns the canonical RFC 9530 lowercase algorithm token (`"sha-256"` or `"sha-512"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - RFC 9530 algorithm identifier.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha256 => ALG_SHA256,
            Self::Sha512 => ALG_SHA512,
        }
    }

    /// Parses an RFC 9530 algorithm token (`"sha-256"` or `"sha-512"`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Lowercase RFC 8941 algorithm key token.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Matching algorithm, or `None` when unsupported.
    #[inline(always)]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            ALG_SHA256 => Some(Self::Sha256),
            ALG_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Returns the raw digest byte length (`32` for SHA-256, `64` for SHA-512).
    ///
    /// # Returns
    ///
    /// - `usize` - Raw cryptographic hash output length in bytes.
    #[inline(always)]
    pub fn digest_len(&self) -> usize {
        match self {
            Self::Sha256 => SHA256_RAW_LEN,
            Self::Sha512 => SHA512_RAW_LEN,
        }
    }

    /// Returns the padded standard Base64 length (`44` for SHA-256, `88` for SHA-512).
    ///
    /// # Returns
    ///
    /// - `usize` - Standard Base64 encoded length in ASCII bytes.
    #[inline(always)]
    pub fn base64_len(&self) -> usize {
        match self {
            Self::Sha256 => SHA256_B64_LEN,
            Self::Sha512 => SHA512_B64_LEN,
        }
    }
}

/// Helper methods for [`DigestVerifyStatus`].
impl DigestVerifyStatus {
    /// Returns the stable machine-readable snake-case status label.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Status string (`"verified"`, `"failed"`, `"missing"`, or `"skipped"`).
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => STATUS_VERIFIED,
            Self::Failed => STATUS_FAILED,
            Self::Missing => STATUS_MISSING,
            Self::Skipped => STATUS_SKIPPED,
        }
    }
}

/// Helper methods for [`WantDigestPreferences`].
impl WantDigestPreferences {
    /// Parses a `Want-Content-Digest` or `Want-Repr-Digest` header string into preference weights.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw preference header string (e.g. `"sha-512=10, sha-256=5"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Parsed algorithm weights.
    #[inline]
    pub fn parse(header_value: &str) -> Self {
        parse_want_digest_header(header_value)
    }

    /// Selects the highest-priority supported algorithm requested with a non-zero weight (`1..=10`).
    ///
    /// Ties favor `Sha256` for lower compute latency.
    ///
    /// # Returns
    ///
    /// - `Option<DigestAlgorithm>` - Preferred algorithm, or `None` when none has positive weight.
    #[inline]
    pub fn preferred_algorithm(&self) -> Option<DigestAlgorithm> {
        let s256: u8 = self.get_sha256().unwrap_or(0);
        let s512: u8 = self.get_sha512().unwrap_or(0);
        if s256 == 0 && s512 == 0 {
            return None;
        }
        if s512 > s256 {
            return Some(DigestAlgorithm::Sha512);
        }
        Some(DigestAlgorithm::Sha256)
    }

    /// Reports whether any supported algorithm preference was specified (including explicit `0`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `sha-256` or `sha-512` appeared in the preference header.
    #[inline(always)]
    pub fn has_any(&self) -> bool {
        self.get_sha256().is_some() || self.get_sha512().is_some()
    }
}

/// Default configuration for [`HttpDigestConfig`].
impl Default for HttpDigestConfig {
    /// Creates an [`HttpDigestConfig`] with production RFC 9530 defaults (`RequireMutating`, `Reject400`, `Sha256`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: DigestMode::Enforce,
            request_policy: RequestDigestPolicy::RequireMutating,
            failure_action: DigestFailureAction::Reject400,
            verify_header: DigestFieldKind::Both,
            response_signing: ResponseSigningPolicy::Sha256,
            sign_header: DigestFieldKind::ContentDigest,
            min_body_bytes: 0,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            overwrite_existing: false,
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
            exclude_methods: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`HttpDigestConfig`].
impl HttpDigestConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `DigestMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: DigestMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the incoming request digest requirement policy.
    ///
    /// # Arguments
    ///
    /// - `RequestDigestPolicy` - Desired request verification policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_request_policy(mut self, policy: RequestDigestPolicy) -> Self {
        self.set_request_policy(policy);
        self
    }

    /// Sets the action applied when incoming request digest verification fails or is missing.
    ///
    /// # Arguments
    ///
    /// - `DigestFailureAction` - Desired failure action (`Reject400`, `Reject401`, or `Monitor`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_failure_action(mut self, action: DigestFailureAction) -> Self {
        self.set_failure_action(action);
        self
    }

    /// Sets which incoming digest header(s) are inspected (`ContentDigest`, `ReprDigest`, or `Both`).
    ///
    /// # Arguments
    ///
    /// - `DigestFieldKind` - Target incoming header kind.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_verify_header(mut self, kind: DigestFieldKind) -> Self {
        self.set_verify_header(kind);
        self
    }

    /// Sets the outgoing response signing policy.
    ///
    /// # Arguments
    ///
    /// - `ResponseSigningPolicy` - Desired response signing policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_signing(mut self, policy: ResponseSigningPolicy) -> Self {
        self.set_response_signing(policy);
        self
    }

    /// Sets which digest header(s) are emitted on outgoing responses (`ContentDigest`, `ReprDigest`, or `Both`).
    ///
    /// # Arguments
    ///
    /// - `DigestFieldKind` - Target outgoing header kind.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sign_header(mut self, kind: DigestFieldKind) -> Self {
        self.set_sign_header(kind);
        self
    }

    /// Sets the minimum response body size in bytes required before automatic signing applies.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum body size in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_min_body_bytes(mut self, min_bytes: usize) -> Self {
        self.set_min_body_bytes(min_bytes);
        self
    }

    /// Sets the maximum request or response body size in bytes eligible for hashing.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body size in bytes (must be greater than zero).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_body_bytes(max_bytes);
        self
    }

    /// Controls whether outgoing response signing overwrites an already-present digest header.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to overwrite existing headers, `false` to preserve them.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(overwrite);
        self
    }

    /// Adds an exact request path bypassed without digest verification or signing.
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

    /// Adds a segment-bounded request path prefix bypassed without digest verification or signing.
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

    /// Adds an HTTP method bypassed without incoming request digest verification.
    ///
    /// # Arguments
    ///
    /// - `Method` - HTTP method to exclude.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exclude_method(mut self, method: Method) -> Self {
        self.get_mut_exclude_methods().push(method);
        self
    }
}

/// Core RFC 9530 hashing, parsing, verification, signing, and middleware methods for [`HttpDigestEngine`].
impl HttpDigestEngine {
    /// Compiles and validates an [`HttpDigestConfig`] into an immutable [`HttpDigestEngine`].
    ///
    /// # Arguments
    ///
    /// - `HttpDigestConfig` - Declarative HTTP digest configuration.
    ///
    /// # Returns
    ///
    /// - `HttpDigestResult<Self>` - Compiled engine or configuration validation error.
    pub fn new(config: HttpDigestConfig) -> HttpDigestResult<Self> {
        let HttpDigestConfig {
            mode,
            request_policy,
            failure_action,
            verify_header,
            response_signing,
            sign_header,
            min_body_bytes,
            max_body_bytes,
            overwrite_existing,
            exclude_paths: raw_exclude_paths,
            exclude_prefixes: raw_exclude_prefixes,
            exclude_methods,
        } = config;
        if max_body_bytes == 0 {
            return Err(HttpDigestError::ZeroMaxBodyBytes);
        }
        if min_body_bytes > max_body_bytes {
            return Err(HttpDigestError::InvalidBodyBounds);
        }
        let normalized_policy: RequestDigestPolicy = match request_policy {
            RequestDigestPolicy::RequirePrefixes(prefixes) => {
                let mut normalized: Vec<String> = Vec::with_capacity(prefixes.len());
                for raw_prefix in prefixes {
                    normalized.push(normalize_route_prefix(raw_prefix.as_str())?);
                }
                RequestDigestPolicy::RequirePrefixes(normalized)
            }
            other => other,
        };
        let mut exclude_paths: Vec<String> = Vec::with_capacity(raw_exclude_paths.len());
        let mut exclude_exact_len_mask: u64 = 0;
        let mut exclude_exact_first_mask: [u64; 4] = [0u64; 4];
        let mut exclude_has_root_exact: bool = false;
        for raw_path in raw_exclude_paths {
            if !raw_path.starts_with('/') {
                return Err(HttpDigestError::InvalidPath(raw_path));
            }
            if raw_path.as_str() == "/" {
                exclude_has_root_exact = true;
            } else {
                exclude_exact_len_mask |= path_len_bit(raw_path.len());
                path_mask_insert(&mut exclude_exact_first_mask, raw_path.as_bytes()[1]);
            }
            exclude_paths.push(raw_path);
        }
        let mut exclude_prefixes: Vec<String> = Vec::with_capacity(raw_exclude_prefixes.len());
        let mut exclude_prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut exclude_has_root_prefix: bool = false;
        for raw_prefix in raw_exclude_prefixes {
            let norm: String = normalize_route_prefix(raw_prefix.as_str())?;
            if norm.as_str() == "/" {
                exclude_has_root_prefix = true;
            } else {
                path_mask_insert(&mut exclude_prefix_first_mask, norm.as_bytes()[1]);
            }
            exclude_prefixes.push(norm);
        }
        let has_path_exclusions: bool = !exclude_paths.is_empty() || !exclude_prefixes.is_empty();
        let mut exclude_methods_mask: u16 = 0;
        for method in &exclude_methods {
            exclude_methods_mask |= method_to_bit(method);
        }
        let telemetry: Box<[HttpDigestTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| HttpDigestTelemetryStripe::default()));
        let inner: HttpDigestEngineInner = HttpDigestEngineInner {
            mode,
            request_policy: normalized_policy,
            failure_action,
            verify_header,
            response_signing,
            sign_header,
            min_body_bytes,
            max_body_bytes,
            overwrite_existing,
            exclude_paths: exclude_paths.into_boxed_slice(),
            exclude_prefixes: exclude_prefixes.into_boxed_slice(),
            has_path_exclusions,
            exclude_exact_len_mask,
            exclude_exact_first_mask,
            exclude_has_root_exact,
            exclude_prefix_first_mask,
            exclude_has_root_prefix,
            exclude_methods: exclude_methods.into_boxed_slice(),
            exclude_methods_mask,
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
    /// - `&HttpDigestEngineInner` - Immutable compiled state.
    #[inline(always)]
    fn inner_ref(&self) -> &HttpDigestEngineInner {
        let Self { inner } = self;
        inner.as_ref()
    }

    /// Computes a single formatted RFC 9530 digest member (e.g. `sha-256=:...:`) for `body`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Payload bytes to hash.
    /// - `DigestAlgorithm` - Target digest algorithm (`Sha256` or `Sha512`).
    ///
    /// # Returns
    ///
    /// - `String` - Formatted RFC 8941 byte-sequence dictionary member.
    #[inline]
    pub fn compute_header_value(body: &[u8], algorithm: DigestAlgorithm) -> String {
        match algorithm {
            DigestAlgorithm::Sha256 => format_digest_header(body, true, false),
            DigestAlgorithm::Sha512 => format_digest_header(body, false, true),
        }
    }

    /// Computes a dual-algorithm RFC 9530 digest dictionary (`sha-256=:...:, sha-512=:...:`) for `body`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Payload bytes to hash.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted dual-member RFC 8941 dictionary string.
    #[inline]
    pub fn compute_dual_header_value(body: &[u8]) -> String {
        format_digest_header(body, true, true)
    }

    /// Parses an RFC 9530 `Content-Digest` or `Repr-Digest` structured dictionary header value.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw header value.
    ///
    /// # Returns
    ///
    /// - `HttpDigestResult<Vec<DigestEntry>>` - Parsed supported digest entries or syntax error.
    #[inline]
    pub fn parse_digest_header(header_value: &str) -> HttpDigestResult<Vec<DigestEntry>> {
        parse_digest_dictionary(header_value)
    }

    /// Verifies an RFC 9530 digest header value against `body` in constant time.
    ///
    /// Every supported digest member present in `header_value` must match `body` (preventing
    /// downgrade/confusion attacks when multiple algorithms are supplied). At least one supported
    /// algorithm (`sha-256` or `sha-512`) must be present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Content-Digest` or `Repr-Digest` header value.
    /// - `&[u8]` - Payload bytes to verify against.
    ///
    /// # Returns
    ///
    /// - `HttpDigestResult<DigestAlgorithm>` - Matched algorithm on success or error on mismatch/syntax failure.
    pub fn verify_digest_header(
        header_value: &str,
        body: &[u8],
    ) -> HttpDigestResult<DigestAlgorithm> {
        verify_digest_header_zero_alloc(header_value, body)
    }

    /// Reports whether `path` is excluded from digest verification and signing.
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
        let inner: &HttpDigestEngineInner = self.inner_ref();
        if !inner.has_path_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        if pb.len() == 1 && pb[0] == b'/' {
            return inner.exclude_has_root_exact || inner.exclude_has_root_prefix;
        }
        if pb.len() > 1 {
            let first_after: u8 = pb[1];
            if (inner.exclude_exact_len_mask & path_len_bit(pb.len())) != 0
                && path_mask_contains(&inner.exclude_exact_first_mask, first_after)
                && inner
                    .exclude_paths
                    .iter()
                    .any(|exempt: &String| exempt.as_str() == path)
            {
                return true;
            }
            if inner.exclude_has_root_prefix {
                return true;
            }
            if !inner.exclude_prefixes.is_empty()
                && path_mask_contains(&inner.exclude_prefix_first_mask, first_after)
                && inner
                    .exclude_prefixes
                    .iter()
                    .any(|prefix: &String| matches_segment_prefix(path, prefix.as_str()))
            {
                return true;
            }
        }
        false
    }

    /// Reports whether `method` is excluded from incoming digest verification.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming HTTP request method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `method` is in `exclude_methods`.
    #[inline]
    pub fn is_method_excluded(&self, method: &Method) -> bool {
        let inner: &HttpDigestEngineInner = self.inner_ref();
        let bit: u16 = method_to_bit(method);
        if (inner.exclude_methods_mask & bit) == 0 {
            return false;
        }
        if bit != METHOD_BIT_OTHER {
            return true;
        }
        inner
            .exclude_methods
            .iter()
            .any(|excluded: &Method| excluded == method)
    }

    /// Reports whether a digest header is mandatory for the given `(method, path)` pair.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming HTTP request method.
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the configured [`RequestDigestPolicy`] requires a digest header.
    #[inline]
    pub fn is_digest_required(&self, method: &Method, path: &str) -> bool {
        match &self.inner_ref().request_policy {
            RequestDigestPolicy::VerifyIfPresent => false,
            RequestDigestPolicy::RequireAll => true,
            RequestDigestPolicy::RequireMutating => is_mutating_method(method),
            RequestDigestPolicy::RequirePrefixes(prefixes) => prefixes
                .iter()
                .any(|prefix: &String| matches_segment_prefix(path, prefix.as_str())),
        }
    }

    /// Borrows the incoming digest header value and kind to verify from `ctx` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<(DigestFieldKind, &'a str)>` - Present header kind and borrowed value, or `None`.
    fn extract_request_digest<'a>(&self, ctx: &'a Context) -> Option<(DigestFieldKind, &'a str)> {
        let inner: &HttpDigestEngineInner = self.inner_ref();
        let headers: &RequestHeaders = ctx.get_request().get_headers();
        if headers.is_empty() {
            return None;
        }
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut cd: Option<&'a str> = None;
            let mut rd: Option<&'a str> = None;
            for (k, vals) in headers.iter() {
                if k.as_str() == HEADER_CONTENT_DIGEST {
                    cd = vals.front().map(String::as_str);
                } else if k.as_str() == HEADER_REPR_DIGEST {
                    rd = vals.front().map(String::as_str);
                }
            }
            return match inner.verify_header {
                DigestFieldKind::ContentDigest => {
                    cd.map(|v: &'a str| (DigestFieldKind::ContentDigest, v))
                }
                DigestFieldKind::ReprDigest => {
                    rd.map(|v: &'a str| (DigestFieldKind::ReprDigest, v))
                }
                DigestFieldKind::Both => cd
                    .map(|v: &'a str| (DigestFieldKind::ContentDigest, v))
                    .or_else(|| rd.map(|v: &'a str| (DigestFieldKind::ReprDigest, v))),
            };
        }
        match inner.verify_header {
            DigestFieldKind::ContentDigest => headers
                .get(HEADER_CONTENT_DIGEST)
                .and_then(|vals: &VecDeque<String>| vals.front())
                .map(|val: &String| (DigestFieldKind::ContentDigest, val.as_str())),
            DigestFieldKind::ReprDigest => headers
                .get(HEADER_REPR_DIGEST)
                .and_then(|vals: &VecDeque<String>| vals.front())
                .map(|val: &String| (DigestFieldKind::ReprDigest, val.as_str())),
            DigestFieldKind::Both => {
                if let Some(val) = headers
                    .get(HEADER_CONTENT_DIGEST)
                    .and_then(|vals: &VecDeque<String>| vals.front())
                {
                    return Some((DigestFieldKind::ContentDigest, val.as_str()));
                }
                headers
                    .get(HEADER_REPR_DIGEST)
                    .and_then(|vals: &VecDeque<String>| vals.front())
                    .map(|val: &String| (DigestFieldKind::ReprDigest, val.as_str()))
            }
        }
    }

    /// Extracts merged client `Want-Content-Digest` / `Want-Repr-Digest` preferences for `target_kind`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `DigestFieldKind` - Target outgoing header (`ContentDigest` or `ReprDigest`).
    ///
    /// # Returns
    ///
    /// - `WantDigestPreferences` - Merged preference weights from matching request headers.
    fn extract_want_preferences(
        ctx: &Context,
        target_kind: DigestFieldKind,
    ) -> WantDigestPreferences {
        let headers: &RequestHeaders = ctx.get_request().get_headers();
        if headers.is_empty() {
            return WantDigestPreferences::default();
        }
        let header_name: &str = match target_kind {
            DigestFieldKind::ReprDigest => HEADER_WANT_REPR_DIGEST,
            _ => HEADER_WANT_CONTENT_DIGEST,
        };
        let values_opt: Option<&VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut hit: Option<&VecDeque<String>> = None;
            for (k, v) in headers.iter() {
                if k.as_str() == header_name {
                    hit = Some(v);
                    break;
                }
            }
            hit
        } else {
            headers.get(header_name)
        };
        let mut acc: WantDigestPreferences = WantDigestPreferences::default();
        if let Some(values) = values_opt {
            for raw in values {
                merge_want_preferences(&mut acc, parse_want_digest_header(raw.as_str()));
            }
        }
        acc
    }

    /// Evaluates incoming request digest headers, records telemetry and context report, and returns whether to continue.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when request processing should continue; `false` when rejection should be sent.
    pub fn verify_request(&self, ctx: &mut Context) -> bool {
        let inner: &HttpDigestEngineInner = self.inner_ref();
        let stripe: &HttpDigestTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let (excluded, body_too_large, required): (bool, bool, bool) = {
            let req: &Request = ctx.get_request();
            let path: &str = req.get_path().as_str();
            let method: &Method = req.get_method();
            let is_excl: bool = self.is_path_excluded(path) || self.is_method_excluded(method);
            let too_big: bool = req.get_body().len() > inner.max_body_bytes;
            let reqd: bool = !is_excl && !too_big && self.is_digest_required(method, path);
            (is_excl, too_big, reqd)
        };
        if excluded || body_too_large {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            set_report_attr_reusing_slot(ctx, cached_report_skipped());
            return true;
        }
        let should_enforce_reject: bool = inner.mode == DigestMode::Enforce
            && inner.failure_action != DigestFailureAction::Monitor;
        let outcome: Option<(DigestFieldKind, HttpDigestResult<DigestAlgorithm>)> = self
            .extract_request_digest(ctx)
            .map(|(kind, val): (DigestFieldKind, &str)| {
                let body: &[u8] = ctx.get_request().get_body();
                (kind, Self::verify_digest_header(val, body))
            });
        let Some((header_kind, verify_res)) = outcome else {
            if !required {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                set_report_attr_reusing_slot(ctx, cached_report_skipped());
                return true;
            }
            stripe.missing_rejected.fetch_add(1, Ordering::Relaxed);
            set_report_attr_reusing_slot(ctx, cached_report_missing());
            if should_enforce_reject {
                return false;
            }
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        match verify_res {
            Ok(alg) => {
                stripe.verified.fetch_add(1, Ordering::Relaxed);
                set_report_attr_reusing_slot(ctx, cached_report_verified(alg, header_kind));
                true
            }
            Err(_) => {
                stripe.failed.fetch_add(1, Ordering::Relaxed);
                set_report_attr_reusing_slot(ctx, cached_report_failed(header_kind));
                if should_enforce_reject {
                    return false;
                }
                stripe.monitored.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    /// Resolves which `(include_sha256, include_sha512)` flags should be emitted for `prefs`.
    ///
    /// # Arguments
    ///
    /// - `WantDigestPreferences` - Client `Want-*-Digest` preferences.
    ///
    /// # Returns
    ///
    /// - `(bool, bool)` - Tuple of `(emit_sha256, emit_sha512)`.
    fn resolve_signing_algorithms(&self, prefs: WantDigestPreferences) -> (bool, bool) {
        let inner: &HttpDigestEngineInner = self.inner_ref();
        if let Some(preferred) = prefs.preferred_algorithm() {
            return match preferred {
                DigestAlgorithm::Sha256 => (true, false),
                DigestAlgorithm::Sha512 => (false, true),
            };
        }
        if prefs.has_any() {
            return (false, false);
        }
        match inner.response_signing {
            ResponseSigningPolicy::Disabled | ResponseSigningPolicy::NegotiateOnly => {
                (false, false)
            }
            ResponseSigningPolicy::Sha256 => (true, false),
            ResponseSigningPolicy::Sha512 => (false, true),
            ResponseSigningPolicy::Both => (true, true),
        }
    }

    /// Computes which `(emit_sha256, emit_sha512)` flags apply to `kind` on `ctx`, checking existing headers.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    /// - `DigestFieldKind` - Single concrete header kind (`ContentDigest` or `ReprDigest`).
    ///
    /// # Returns
    ///
    /// - `(bool, bool)` - Tuple of `(emit_sha256, emit_sha512)` (both `false` when skipped).
    fn plan_single_header(&self, ctx: &Context, kind: DigestFieldKind) -> (bool, bool) {
        let inner: &HttpDigestEngineInner = self.inner_ref();
        let header_name: &str = match kind {
            DigestFieldKind::ReprDigest => HEADER_REPR_DIGEST,
            _ => HEADER_CONTENT_DIGEST,
        };
        if !inner.overwrite_existing {
            let headers: &ResponseHeaders = ctx.get_response().get_headers();
            if !headers.is_empty() {
                let exists: bool = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                    headers.keys().any(|k: &String| {
                        k.len() == header_name.len() && k.eq_ignore_ascii_case(header_name)
                    })
                } else {
                    headers.contains_key(header_name)
                        || headers
                            .keys()
                            .any(|k: &String| k.eq_ignore_ascii_case(header_name))
                };
                if exists {
                    return (false, false);
                }
            }
        }
        let prefs: WantDigestPreferences = Self::extract_want_preferences(ctx, kind);
        self.resolve_signing_algorithms(prefs)
    }

    /// Signs outgoing response `Content-Digest` and/or `Repr-Digest` headers honoring negotiation and bounds.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of digest headers emitted onto the response.
    pub fn sign_response(&self, ctx: &mut Context) -> usize {
        let inner: &HttpDigestEngineInner = self.inner_ref();
        let stripe: &HttpDigestTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        if inner.response_signing == ResponseSigningPolicy::Disabled {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        if self.is_path_excluded(path) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let body_len: usize = ctx.get_response().get_body().len();
        if body_len < inner.min_body_bytes || body_len > inner.max_body_bytes {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let (cd_256, cd_512): (bool, bool) = match inner.sign_header {
            DigestFieldKind::ContentDigest | DigestFieldKind::Both => {
                self.plan_single_header(ctx, DigestFieldKind::ContentDigest)
            }
            DigestFieldKind::ReprDigest => (false, false),
        };
        let (rd_256, rd_512): (bool, bool) = match inner.sign_header {
            DigestFieldKind::ReprDigest | DigestFieldKind::Both => {
                self.plan_single_header(ctx, DigestFieldKind::ReprDigest)
            }
            DigestFieldKind::ContentDigest => (false, false),
        };
        let need_256: bool = cd_256 || rd_256;
        let need_512: bool = cd_512 || rd_512;
        if !need_256 && !need_512 {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let mut b256: [MaybeUninit<u8>; SHA256_B64_LEN] =
            [const { MaybeUninit::uninit() }; SHA256_B64_LEN];
        let mut b512: [MaybeUninit<u8>; SHA512_B64_LEN] =
            [const { MaybeUninit::uninit() }; SHA512_B64_LEN];
        let s256: Option<&str> = if need_256 {
            Some(compute_sha256_b64_into(
                ctx.get_response().get_body(),
                &mut b256,
            ))
        } else {
            None
        };
        let s512: Option<&str> = if need_512 {
            Some(compute_sha512_b64_into(
                ctx.get_response().get_body(),
                &mut b512,
            ))
        } else {
            None
        };
        let mut emitted: usize = 0;
        let mut stack: [MaybeUninit<u8>; DIGEST_HEADER_STACK_CAP] =
            [const { MaybeUninit::uninit() }; DIGEST_HEADER_STACK_CAP];
        if (cd_256 || cd_512) && (rd_256 || rd_512) && cd_256 == rd_256 && cd_512 == rd_512 {
            let val: &str = format_precomputed_digest_stack(
                if cd_256 { s256 } else { None },
                if cd_512 { s512 } else { None },
                &mut stack,
            );
            let hdrs: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            set_response_header_reusing_slot(hdrs, HEADER_CONTENT_DIGEST, val);
            set_response_header_reusing_slot(hdrs, HEADER_REPR_DIGEST, val);
            emitted = 2;
        } else {
            if cd_256 || cd_512 {
                let val: &str = format_precomputed_digest_stack(
                    if cd_256 { s256 } else { None },
                    if cd_512 { s512 } else { None },
                    &mut stack,
                );
                set_response_header_reusing_slot(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_CONTENT_DIGEST,
                    val,
                );
                emitted += 1;
            }
            if rd_256 || rd_512 {
                let val: &str = format_precomputed_digest_stack(
                    if rd_256 { s256 } else { None },
                    if rd_512 { s512 } else { None },
                    &mut stack,
                );
                set_response_header_reusing_slot(
                    ctx.get_mut_response().get_mut_headers(),
                    HEADER_REPR_DIGEST,
                    val,
                );
                emitted += 1;
            }
        }
        stripe.signed.fetch_add(emitted as u64, Ordering::Relaxed);
        emitted
    }

    /// Emits the configured frozen `400` or `401` JSON wire response onto `stream` and mirrors it in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport write result.
    #[cold]
    #[inline(never)]
    pub(crate) async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Result<(), ResponseError> {
        let is_head: bool = ctx.get_request().get_method().is_head();
        let (status, wire): (HttpStatus, &[u8]) = match self.inner_ref().failure_action {
            DigestFailureAction::Reject401 => (
                HttpStatus::Unauthorized,
                if is_head {
                    FROZEN_401_WIRE_HEAD
                } else {
                    FROZEN_401_WIRE
                },
            ),
            _ => (
                HttpStatus::BadRequest,
                if is_head {
                    FROZEN_400_WIRE_HEAD
                } else {
                    FROZEN_400_WIRE
                },
            ),
        };
        ctx.get_mut_response()
            .set_status_code(status.code())
            .set_header(CONTENT_TYPE, JSON_CONTENT_TYPE)
            .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
            .set_header(HEADER_WANT_CONTENT_DIGEST, WANT_DIGEST_HINT_VALUE)
            .set_body(BODY_REJECT_JSON);
        stream.try_send(wire).await
    }

    /// Aggregates all 32 atomic telemetry stripes into a point-in-time [`HttpDigestMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `HttpDigestMetricsSnapshot` - Aggregated counters across all worker stripes.
    pub fn metrics(&self) -> HttpDigestMetricsSnapshot {
        let mut snap: HttpDigestMetricsSnapshot = HttpDigestMetricsSnapshot::default();
        for stripe in self.inner_ref().telemetry.iter() {
            snap.verified += stripe.verified.load(Ordering::Relaxed);
            snap.failed += stripe.failed.load(Ordering::Relaxed);
            snap.missing_rejected += stripe.missing_rejected.load(Ordering::Relaxed);
            snap.signed += stripe.signed.load(Ordering::Relaxed);
            snap.skipped += stripe.skipped.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        for stripe in self.inner_ref().telemetry.iter() {
            stripe.verified.store(0, Ordering::Relaxed);
            stripe.failed.store(0, Ordering::Relaxed);
            stripe.missing_rejected.store(0, Ordering::Relaxed);
            stripe.signed.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller for [`HttpDigestPlugin`].
impl HttpDigestPlugin {
    /// Initializes the global [`HttpDigestEngine`] installed into [`HttpDigestRequestHook`] and [`HttpDigestResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `HttpDigestConfig` - Declarative HTTP digest configuration.
    ///
    /// # Returns
    ///
    /// - `HttpDigestResult<HttpDigestEngine>` - Installed engine handle or error.
    pub fn init(config: HttpDigestConfig) -> HttpDigestResult<HttpDigestEngine> {
        let engine: HttpDigestEngine = HttpDigestEngine::new(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs a pre-built [`HttpDigestEngine`] into the global plugin hook state.
    ///
    /// # Arguments
    ///
    /// - `HttpDigestEngine` - Compiled HTTP digest engine.
    ///
    /// # Returns
    ///
    /// - `HttpDigestResult<()>` - `Ok(())` on first initialization, or `AlreadyInitialized`.
    pub fn init_with_engine(engine: HttpDigestEngine) -> HttpDigestResult<()> {
        GLOBAL_HTTP_DIGEST_ENGINE
            .set(engine)
            .map_err(|_| HttpDigestError::AlreadyInitialized)
    }

    /// Reports whether the global [`HttpDigestEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`HttpDigestPlugin::init`] succeeds.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_HTTP_DIGEST_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`HttpDigestEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<HttpDigestEngine>` - Cloned engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<HttpDigestEngine> {
        GLOBAL_HTTP_DIGEST_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<HttpDigestMetricsSnapshot>` - Telemetry snapshot, or `None`.
    pub fn metrics() -> Option<HttpDigestMetricsSnapshot> {
        GLOBAL_HTTP_DIGEST_ENGINE
            .get()
            .map(HttpDigestEngine::metrics)
    }

    /// Extracts the [`HttpDigestReport`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<HttpDigestReport>` - Cloned verification report, or `None`.
    pub fn get_report(ctx: &Context) -> Option<HttpDigestReport> {
        ctx.try_get_attribute(ATTR_HTTP_DIGEST_REPORT)
    }
}

/// Implements [`ServerHook`] for [`HttpDigestRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for HttpDigestRequestHook {
    /// Verifies incoming HTTP digest headers synchronously without allocating a future whenever allowed.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to defer rejection wire emission to `handle`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_HTTP_DIGEST_ENGINE.get() else {
            return Some(Status::Continue);
        };
        if engine.verify_request(ctx) {
            Some(Status::Continue)
        } else {
            None
        }
    }

    /// Constructs [`HttpDigestRequestHook`] for async rejection wire delivery.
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

    /// Emits the frozen `400` or `401` JSON response when `try_handle_sync` deferred a rejected request.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection, or `Status::Continue` if uninitialized.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_HTTP_DIGEST_ENGINE.get() else {
            return Status::Continue;
        };
        let _: Result<(), ResponseError> = engine.send_rejection(stream, ctx).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`HttpDigestResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for HttpDigestResponseHook {
    /// Emits `Content-Digest` and/or `Repr-Digest` onto outgoing responses synchronously.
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
        if let Some(engine) = GLOBAL_HTTP_DIGEST_ENGINE.get() {
            let _: usize = engine.sign_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`HttpDigestResponseHook`].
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
        if let Some(engine) = GLOBAL_HTTP_DIGEST_ENGINE.get() {
            let _: usize = engine.sign_response(ctx);
        }
        Status::Continue
    }
}
