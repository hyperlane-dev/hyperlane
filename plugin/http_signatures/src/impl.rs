use super::*;

/// RFC 9421 algorithm string conversion helpers for [`HttpSignatureAlgorithm`].
impl HttpSignatureAlgorithm {
    /// Returns the canonical RFC 9421 algorithm identifier string.
    ///
    /// # Returns
    ///
    /// - `&'static str` - `"hmac-sha256"`, `"hmac-sha512"`, or `"ed25519"`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HmacSha256 => ALG_HMAC_SHA256,
            Self::HmacSha512 => ALG_HMAC_SHA512,
            Self::Ed25519 => ALG_ED25519,
        }
    }

    /// Parses a canonical RFC 9421 algorithm identifier string.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate algorithm identifier.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Matching algorithm variant, or `None` if unsupported.
    #[inline]
    pub fn from_alg_str(alg: &str) -> Option<Self> {
        match alg {
            ALG_HMAC_SHA256 => Some(Self::HmacSha256),
            ALG_HMAC_SHA512 => Some(Self::HmacSha512),
            ALG_ED25519 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Formats [`HttpSignatureAlgorithm`] as its canonical RFC 9421 identifier.
impl Display for HttpSignatureAlgorithm {
    /// Writes the algorithm identifier to `f`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Internal wire-frame and compact code conversion helpers for [`HttpSignatureRejectReason`].
impl HttpSignatureRejectReason {
    /// Encodes the rejection reason into a compact non-zero `u8` for keep-alive slot storage.
    ///
    /// # Returns
    ///
    /// - `u8` - Compact code in `1..=8`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn to_code(self) -> u8 {
        match self {
            Self::MissingHeader => REJECT_CODE_MISSING,
            Self::MalformedHeader => REJECT_CODE_MALFORMED,
            Self::UnknownKey => REJECT_CODE_UNKNOWN_KEY,
            Self::AlgorithmMismatch => REJECT_CODE_ALGORITHM,
            Self::ExpiredOrFuture => REJECT_CODE_EXPIRED,
            Self::ReplayedNonce => REJECT_CODE_REPLAY,
            Self::MissingComponent => REJECT_CODE_MISSING_COMPONENT,
            Self::InvalidSignature => REJECT_CODE_INVALID_SIGNATURE,
        }
    }

    /// Decodes a compact slot code back into [`HttpSignatureRejectReason`].
    ///
    /// # Arguments
    ///
    /// - `u8` - Compact code (`0` = none, `1..=8` = reason).
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Decoded rejection reason, or `None` when `code == 0`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            REJECT_CODE_MISSING => Some(Self::MissingHeader),
            REJECT_CODE_MALFORMED => Some(Self::MalformedHeader),
            REJECT_CODE_UNKNOWN_KEY => Some(Self::UnknownKey),
            REJECT_CODE_ALGORITHM => Some(Self::AlgorithmMismatch),
            REJECT_CODE_EXPIRED => Some(Self::ExpiredOrFuture),
            REJECT_CODE_REPLAY => Some(Self::ReplayedNonce),
            REJECT_CODE_MISSING_COMPONENT => Some(Self::MissingComponent),
            REJECT_CODE_INVALID_SIGNATURE => Some(Self::InvalidSignature),
            _ => None,
        }
    }

    /// Returns the pre-baked HTTP/1.1 `401 Unauthorized` wire bytes for this rejection reason.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the incoming request used the `HEAD` method.
    ///
    /// # Returns
    ///
    /// - `&'static [u8]` - Frozen HTTP/1.1 wire bytes.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn wire_frame(self, is_head: bool) -> &'static [u8] {
        match (self, is_head) {
            (Self::MissingHeader, false) => WIRE_401_MISSING,
            (Self::MissingHeader, true) => WIRE_401_MISSING_HEAD,
            (Self::MalformedHeader, false) => WIRE_401_MALFORMED,
            (Self::MalformedHeader, true) => WIRE_401_MALFORMED_HEAD,
            (Self::UnknownKey, false) => WIRE_401_UNKNOWN_KEY,
            (Self::UnknownKey, true) => WIRE_401_UNKNOWN_KEY_HEAD,
            (Self::AlgorithmMismatch, false) => WIRE_401_ALGORITHM,
            (Self::AlgorithmMismatch, true) => WIRE_401_ALGORITHM_HEAD,
            (Self::ExpiredOrFuture, false) => WIRE_401_EXPIRED,
            (Self::ExpiredOrFuture, true) => WIRE_401_EXPIRED_HEAD,
            (Self::ReplayedNonce, false) => WIRE_401_REPLAY,
            (Self::ReplayedNonce, true) => WIRE_401_REPLAY_HEAD,
            (Self::MissingComponent, false) => WIRE_401_MISSING_COMPONENT,
            (Self::MissingComponent, true) => WIRE_401_MISSING_COMPONENT_HEAD,
            (Self::InvalidSignature, false) => WIRE_401_INVALID_SIGNATURE,
            (Self::InvalidSignature, true) => WIRE_401_INVALID_SIGNATURE_HEAD,
        }
    }

    /// Returns the JSON error body matching this rejection reason for HTTP/2 and HTTP/3 responses.
    ///
    /// # Returns
    ///
    /// - `&'static [u8]` - JSON error payload bytes.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn json_body(self) -> &'static [u8] {
        match self {
            Self::MissingHeader => BODY_401_MISSING,
            Self::MalformedHeader => BODY_401_MALFORMED,
            Self::UnknownKey => BODY_401_UNKNOWN_KEY,
            Self::AlgorithmMismatch => BODY_401_ALGORITHM,
            Self::ExpiredOrFuture => BODY_401_EXPIRED,
            Self::ReplayedNonce => BODY_401_REPLAY,
            Self::MissingComponent => BODY_401_MISSING_COMPONENT,
            Self::InvalidSignature => BODY_401_INVALID_SIGNATURE,
        }
    }
}

/// Human-readable formatting for [`HttpSignatureError`].
impl Display for HttpSignatureError {
    /// Writes a descriptive error message for this configuration or lifecycle error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::EmptyKeyId => ERR_EMPTY_KEY_ID,
            Self::InvalidKeyId => ERR_INVALID_KEY_ID,
            Self::DuplicateKeyId => ERR_DUPLICATE_KEY_ID,
            Self::EmptyKeyMaterial => ERR_EMPTY_KEY_MATERIAL,
            Self::InvalidEd25519Key => ERR_INVALID_ED25519_KEY,
            Self::InvalidLabel => ERR_INVALID_LABEL,
            Self::InvalidComponent => ERR_INVALID_COMPONENT,
            Self::InvalidPrefix => ERR_INVALID_PREFIX,
            Self::InvalidResponseSigningKey => ERR_INVALID_RESPONSE_SIGNING_KEY,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        f.write_str(msg)
    }
}

/// Marks [`HttpSignatureError`] as a standard Rust [`Error`].
impl Error for HttpSignatureError {}

/// Secret-redacting [`Debug`] formatting for [`HttpSignatureKey`].
impl Debug for HttpSignatureKey {
    /// Formats [`HttpSignatureKey`] without exposing secret key material.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_KEY_STRUCT_NAME)
            .field(DEBUG_FIELD_KEY_ID, &self.key_id)
            .field(DEBUG_FIELD_ALGORITHM, &self.algorithm)
            .field(DEBUG_FIELD_SECRET, &REDACTED_VALUE)
            .field(DEBUG_FIELD_HAS_SEED, &self.signing_seed.is_some())
            .field(DEBUG_FIELD_EXPIRES_AT, &self.expires_at)
            .finish()
    }
}

/// Constructors and fluent builders for [`HttpSignatureKey`].
impl HttpSignatureKey {
    /// Creates an `hmac-sha256` signing and verification key.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Unique `keyid` identifier.
    /// - `impl Into<Vec<u8>>` - Raw HMAC-SHA256 shared secret bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed key entry.
    pub fn hmac_sha256(key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            key_id: key_id.into(),
            algorithm: HttpSignatureAlgorithm::HmacSha256,
            secret_or_public: secret.into(),
            signing_seed: None,
            expires_at: None,
        }
    }

    /// Creates an `hmac-sha512` signing and verification key.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Unique `keyid` identifier.
    /// - `impl Into<Vec<u8>>` - Raw HMAC-SHA512 shared secret bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed key entry.
    pub fn hmac_sha512(key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            key_id: key_id.into(),
            algorithm: HttpSignatureAlgorithm::HmacSha512,
            secret_or_public: secret.into(),
            signing_seed: None,
            expires_at: None,
        }
    }

    /// Creates a verify-only `ed25519` public key from a 32-byte raw Ed25519 public key.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Unique `keyid` identifier.
    /// - `impl Into<Vec<u8>>` - Raw 32-byte Ed25519 public key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Verify-only Ed25519 key entry.
    pub fn ed25519_public(key_id: impl Into<String>, public_key: impl Into<Vec<u8>>) -> Self {
        Self {
            key_id: key_id.into(),
            algorithm: HttpSignatureAlgorithm::Ed25519,
            secret_or_public: public_key.into(),
            signing_seed: None,
            expires_at: None,
        }
    }

    /// Creates a sign-and-verify `ed25519` key pair from a 32-byte raw Ed25519 seed.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Unique `keyid` identifier.
    /// - `impl Into<Vec<u8>>` - Raw 32-byte Ed25519 seed bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Sign-and-verify Ed25519 key entry.
    pub fn ed25519_seed(key_id: impl Into<String>, seed: impl Into<Vec<u8>>) -> Self {
        Self {
            key_id: key_id.into(),
            algorithm: HttpSignatureAlgorithm::Ed25519,
            secret_or_public: Vec::new(),
            signing_seed: Some(seed.into()),
            expires_at: None,
        }
    }

    /// Attaches a Unix epoch expiration timestamp (in seconds) to this key for graceful rotation.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unix timestamp in seconds after which this key is rejected.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated key entry.
    pub fn with_expires_at(mut self, expires_at: u64) -> Self {
        self.set_expires_at(Some(expires_at));
        self
    }
}

/// Constructors and fluent builders for [`ResponseSigningConfig`].
impl ResponseSigningConfig {
    /// Creates a response signing configuration covering `["@status"]` with label `"sig1"`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Signing-capable key ID present in the engine key ring.
    ///
    /// # Returns
    ///
    /// - `Self` - Default response signing configuration.
    pub fn new(key_id: impl Into<String>) -> Self {
        Self {
            label: DEFAULT_SIGNATURE_LABEL.to_owned(),
            key_id: key_id.into(),
            covered_components: vec![COMPONENT_STATUS.to_owned()],
            include_created: true,
            expires_in_secs: None,
            include_nonce: false,
        }
    }

    /// Sets the RFC 8941 signature dictionary label for outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - RFC 8941 dictionary key label.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.set_label(label.into());
        self
    }

    /// Appends one RFC 9421 component identifier to the covered response components list.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Component identifier (for example `"content-type"` or `"content-digest"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_covered_component(mut self, component: impl Into<String>) -> Self {
        self.get_mut_covered_components().push(component.into());
        self
    }

    /// Replaces the covered response components list.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Ordered list of RFC 9421 component identifiers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_covered_components(mut self, components: Vec<String>) -> Self {
        self.set_covered_components(components);
        self
    }

    /// Configures whether outgoing response signatures include the `created` parameter.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to include `created=<unix_secs>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_created(mut self, include_created: bool) -> Self {
        self.set_include_created(include_created);
        self
    }

    /// Sets a relative response signature lifetime in seconds to emit `expires=<created + secs>`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Lifetime in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_expires_in_secs(mut self, expires_in_secs: u64) -> Self {
        self.set_expires_in_secs(Some(expires_in_secs));
        self
    }

    /// Configures whether outgoing response signatures include a monotonic `nonce` parameter.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit a unique response nonce.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_nonce(mut self, include_nonce: bool) -> Self {
        self.set_include_nonce(include_nonce);
        self
    }
}

/// Constructors and fluent builders for [`HttpSignaturePathRule`].
impl HttpSignaturePathRule {
    /// Creates a path override rule matching segment-bounded `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - New path rule defaulting to [`HttpSignatureMode::Enforce`].
    pub fn new(path_prefix: impl Into<String>) -> Self {
        Self {
            path_prefix: path_prefix.into(),
            mode: HttpSignatureMode::Enforce,
            required_components: Vec::new(),
            bypass: false,
        }
    }

    /// Sets the enforcement mode for matching paths.
    ///
    /// # Arguments
    ///
    /// - `HttpSignatureMode` - Override enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_mode(mut self, mode: HttpSignatureMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Appends a required covered component for matching paths.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Required RFC 9421 component identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_required_component(mut self, component: impl Into<String>) -> Self {
        self.get_mut_required_components().push(component.into());
        self
    }

    /// Enables or disables complete bypass of request signature verification for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to bypass verification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_bypass(mut self, bypass: bool) -> Self {
        self.set_bypass(bypass);
        self
    }
}

/// Constructors and fluent builders for [`HttpSignatureSignParams`].
impl HttpSignatureSignParams {
    /// Creates signing parameters for `key_id` covering `["@method", "@path"]` under label `"sig1"`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Signing-capable key ID in the active key ring.
    ///
    /// # Returns
    ///
    /// - `Self` - Default request signing parameters.
    pub fn new(key_id: impl Into<String>) -> Self {
        Self {
            label: DEFAULT_SIGNATURE_LABEL.to_owned(),
            key_id: key_id.into(),
            covered_components: vec![COMPONENT_METHOD.to_owned(), COMPONENT_PATH.to_owned()],
            created: None,
            expires: None,
            nonce: None,
        }
    }

    /// Sets the RFC 8941 signature dictionary label.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - RFC 8941 key label.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated signing parameters.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.set_label(label.into());
        self
    }

    /// Replaces the ordered list of covered RFC 9421 components.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Covered component identifiers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated signing parameters.
    pub fn with_covered_components(mut self, components: Vec<String>) -> Self {
        self.set_covered_components(components);
        self
    }

    /// Sets the `created` Unix timestamp parameter in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated signing parameters.
    pub fn with_created(mut self, created: u64) -> Self {
        self.set_created(Some(created));
        self
    }

    /// Sets the `expires` Unix timestamp parameter in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated signing parameters.
    pub fn with_expires(mut self, expires: u64) -> Self {
        self.set_expires(Some(expires));
        self
    }

    /// Sets the anti-replay `nonce` parameter.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Nonce string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated signing parameters.
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.set_nonce(Some(nonce.into()));
        self
    }
}

/// Default configuration for [`HttpSignatureConfig`].
impl Default for HttpSignatureConfig {
    /// Constructs a default RFC 9421 configuration requiring `@method` and `@path` with 60s skew and 300s max age.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            mode: HttpSignatureMode::Enforce,
            label: None,
            required_components: vec![COMPONENT_METHOD.to_owned(), COMPONENT_PATH.to_owned()],
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            max_signature_age_secs: DEFAULT_MAX_SIGNATURE_AGE_SECS,
            require_created: true,
            require_nonce: false,
            max_nonces: DEFAULT_MAX_NONCES,
            method_mask: HTTP_SIG_METHOD_ANY,
            include_prefixes: Vec::new(),
            exempt_prefixes: Vec::new(),
            path_rules: Vec::new(),
            response_signing: None,
        }
    }
}

/// Fluent builder methods for [`HttpSignatureConfig`].
impl HttpSignatureConfig {
    /// Creates a new configuration initialized with a single key.
    ///
    /// # Arguments
    ///
    /// - `HttpSignatureKey` - Primary signing or verification key.
    ///
    /// # Returns
    ///
    /// - `Self` - Configuration containing `key`.
    pub fn with_single_key(key: HttpSignatureKey) -> Self {
        Self::default().with_key(key)
    }

    /// Appends a key to the key ring.
    ///
    /// # Arguments
    ///
    /// - `HttpSignatureKey` - Key entry to add.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_key(mut self, key: HttpSignatureKey) -> Self {
        self.get_mut_keys().push(key);
        self
    }

    /// Sets the default request verification enforcement mode.
    ///
    /// # Arguments
    ///
    /// - `HttpSignatureMode` - Enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: HttpSignatureMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Restricts verification to a specific RFC 8941 signature dictionary label.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Required label (for example `"sig1"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.set_label(Some(label.into()));
        self
    }

    /// Appends a required covered component identifier.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Required component (for example `"content-digest"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_component(mut self, component: impl Into<String>) -> Self {
        self.get_mut_required_components().push(component.into());
        self
    }

    /// Replaces the default required covered components list.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Ordered list of required component identifiers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_components(mut self, components: Vec<String>) -> Self {
        self.set_required_components(components);
        self
    }

    /// Sets the maximum tolerated clock skew in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Clock skew tolerance in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_clock_skew_secs(mut self, secs: u64) -> Self {
        self.set_max_clock_skew_secs(secs);
        self
    }

    /// Sets the maximum signature age in seconds when `expires` is not specified.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum signature age in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_signature_age_secs(mut self, secs: u64) -> Self {
        self.set_max_signature_age_secs(secs);
        self
    }

    /// Configures whether incoming request signatures must contain a `created` timestamp.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to require `created`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_require_created(mut self, require_created: bool) -> Self {
        self.set_require_created(require_created);
        self
    }

    /// Configures whether incoming request signatures must contain a non-replayed `nonce`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to require `nonce` replay validation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_require_nonce(mut self, require_nonce: bool) -> Self {
        self.set_require_nonce(require_nonce);
        self
    }

    /// Sets the total bounded nonce replay cache capacity across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Total nonce cache capacity.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_nonces(mut self, max_nonces: usize) -> Self {
        self.set_max_nonces(max_nonces);
        self
    }

    /// Sets the HTTP method bitmask enforced by request verification.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `HTTP_SIG_METHOD_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_method_mask(mut self, method_mask: u16) -> Self {
        self.set_method_mask(method_mask);
        self
    }

    /// Adds a segment-bounded path prefix where signature verification is enforced.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_include_prefixes().push(prefix.into());
        self
    }

    /// Adds a segment-bounded path prefix exempt from request signature verification.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Adds a segment-bounded path override rule.
    ///
    /// # Arguments
    ///
    /// - `HttpSignaturePathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: HttpSignaturePathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Enables outgoing response signing via [`HttpSignaturesResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `ResponseSigningConfig` - Response signing policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_signing(mut self, signing: ResponseSigningConfig) -> Self {
        self.set_response_signing(Some(signing));
        self
    }
}

/// Cryptographic compilation, signing, and verification methods for [`CompiledKey`].
impl CompiledKey {
    /// Compiles and validates one [`HttpSignatureKey`] into precomputed key material.
    ///
    /// # Arguments
    ///
    /// - `&HttpSignatureKey` - Raw key configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HttpSignatureError>` - Compiled key or validation error.
    pub(crate) fn compile(key: &HttpSignatureKey) -> Result<Self, HttpSignatureError> {
        let key_id: &str = key.get_key_id().as_str();
        if key_id.is_empty() {
            return Err(HttpSignatureError::EmptyKeyId);
        }
        if !is_safe_sf_string(key_id) {
            return Err(HttpSignatureError::InvalidKeyId);
        }
        let material: CompiledKeyMaterial = match key.get_algorithm() {
            HttpSignatureAlgorithm::HmacSha256 => {
                if key.get_secret_or_public().is_empty() {
                    return Err(HttpSignatureError::EmptyKeyMaterial);
                }
                CompiledKeyMaterial::HmacSha256(Key::new(
                    HMAC_SHA256,
                    key.get_secret_or_public().as_slice(),
                ))
            }
            HttpSignatureAlgorithm::HmacSha512 => {
                if key.get_secret_or_public().is_empty() {
                    return Err(HttpSignatureError::EmptyKeyMaterial);
                }
                CompiledKeyMaterial::HmacSha512(Key::new(
                    HMAC_SHA512,
                    key.get_secret_or_public().as_slice(),
                ))
            }
            HttpSignatureAlgorithm::Ed25519 => {
                if let Some(seed) = key.get_signing_seed() {
                    let kp: Ed25519KeyPair = Ed25519KeyPair::from_seed_unchecked(seed.as_slice())
                        .map_err(|_| HttpSignatureError::InvalidEd25519Key)?;
                    let mut pub_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = [0u8; ED25519_PUBLIC_KEY_LEN];
                    pub_bytes.copy_from_slice(kp.public_key().as_ref());
                    CompiledKeyMaterial::Ed25519SignVerify(pub_bytes, Arc::new(kp))
                } else {
                    let pub_slice: &[u8] = key.get_secret_or_public().as_slice();
                    if pub_slice.len() != ED25519_PUBLIC_KEY_LEN {
                        return Err(HttpSignatureError::InvalidEd25519Key);
                    }
                    let mut pub_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = [0u8; ED25519_PUBLIC_KEY_LEN];
                    pub_bytes.copy_from_slice(pub_slice);
                    CompiledKeyMaterial::Ed25519Verify(pub_bytes)
                }
            }
        };
        let HttpSignatureKey { expires_at, .. } = key;
        Ok(Self {
            material,
            expires_at: *expires_at,
        })
    }

    /// Returns the RFC 9421 algorithm bound to this compiled key.
    ///
    /// # Returns
    ///
    /// - `HttpSignatureAlgorithm` - Key algorithm.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn algorithm(&self) -> HttpSignatureAlgorithm {
        let Self { material, .. } = self;
        match material {
            CompiledKeyMaterial::HmacSha256(_) => HttpSignatureAlgorithm::HmacSha256,
            CompiledKeyMaterial::HmacSha512(_) => HttpSignatureAlgorithm::HmacSha512,
            CompiledKeyMaterial::Ed25519Verify(_)
            | CompiledKeyMaterial::Ed25519SignVerify(_, _) => HttpSignatureAlgorithm::Ed25519,
        }
    }

    /// Clones a signing-capable [`CompiledSigningMaterial`] handle if this key supports signing.
    ///
    /// # Returns
    ///
    /// - `Option<CompiledSigningMaterial>` - Signing handle, or `None` for verify-only Ed25519 keys.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn to_signing_material(&self) -> Option<CompiledSigningMaterial> {
        let Self { material, .. } = self;
        match material {
            CompiledKeyMaterial::HmacSha256(key) => {
                Some(CompiledSigningMaterial::HmacSha256(key.clone()))
            }
            CompiledKeyMaterial::HmacSha512(key) => {
                Some(CompiledSigningMaterial::HmacSha512(key.clone()))
            }
            CompiledKeyMaterial::Ed25519SignVerify(_, kp) => {
                Some(CompiledSigningMaterial::Ed25519(Arc::clone(kp)))
            }
            CompiledKeyMaterial::Ed25519Verify(_) => None,
        }
    }

    /// Verifies `signature_bytes` against canonical signature base `base`.
    ///
    /// Uses 16-byte NEON/SSE2 constant-time comparison for HMAC tags and `ring` Ed25519 verification for EdDSA.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Canonical RFC 9421 signature-base bytes.
    /// - `&[u8]` - Decoded raw signature bytes from the `Signature` header.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the signature is cryptographically valid.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn verify(&self, base: &[u8], signature_bytes: &[u8]) -> bool {
        let Self { material, .. } = self;
        match material {
            CompiledKeyMaterial::HmacSha256(key) => {
                let expected: Tag = sign(key, base);
                constant_time_eq_simd(signature_bytes, expected.as_ref())
            }
            CompiledKeyMaterial::HmacSha512(key) => {
                let expected: Tag = sign(key, base);
                constant_time_eq_simd(signature_bytes, expected.as_ref())
            }
            CompiledKeyMaterial::Ed25519Verify(pub_bytes)
            | CompiledKeyMaterial::Ed25519SignVerify(pub_bytes, _) => {
                UnparsedPublicKey::new(&ED25519, &pub_bytes[..])
                    .verify(base, signature_bytes)
                    .is_ok()
            }
        }
    }

    /// Signs canonical signature base `base` into stack buffer `dst`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Canonical RFC 9421 signature-base bytes.
    /// - `&mut [MaybeUninit<u8>; ED25519_SIGNATURE_LEN]` - Uninitialized 64-byte stack destination.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Written raw signature byte count (`32` or `64`), or `None` for verify-only keys.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn sign_into(
        &self,
        base: &[u8],
        dst: &mut [MaybeUninit<u8>; ED25519_SIGNATURE_LEN],
    ) -> Option<usize> {
        let Self { material, .. } = self;
        match material {
            CompiledKeyMaterial::HmacSha256(key) => {
                let tag: Tag = sign(key, base);
                let bytes: &[u8] = tag.as_ref();
                // SAFETY: `HMAC_SHA256_LEN == 32 <= ED25519_SIGNATURE_LEN == 64`.
                unsafe {
                    copy_nonoverlapping(
                        bytes.as_ptr(),
                        dst.as_mut_ptr().cast::<u8>(),
                        HMAC_SHA256_LEN,
                    );
                }
                Some(HMAC_SHA256_LEN)
            }
            CompiledKeyMaterial::HmacSha512(key) => {
                let tag: Tag = sign(key, base);
                let bytes: &[u8] = tag.as_ref();
                // SAFETY: `HMAC_SHA512_LEN == 64 == ED25519_SIGNATURE_LEN`.
                unsafe {
                    copy_nonoverlapping(
                        bytes.as_ptr(),
                        dst.as_mut_ptr().cast::<u8>(),
                        HMAC_SHA512_LEN,
                    );
                }
                Some(HMAC_SHA512_LEN)
            }
            CompiledKeyMaterial::Ed25519SignVerify(_, kp) => {
                let sig: Signature = kp.sign(base);
                let bytes: &[u8] = sig.as_ref();
                // SAFETY: `ED25519_SIGNATURE_LEN == 64`.
                unsafe {
                    copy_nonoverlapping(
                        bytes.as_ptr(),
                        dst.as_mut_ptr().cast::<u8>(),
                        ED25519_SIGNATURE_LEN,
                    );
                }
                Some(ED25519_SIGNATURE_LEN)
            }
            CompiledKeyMaterial::Ed25519Verify(_) => None,
        }
    }
}

/// Signing methods for guaranteed signing-capable [`CompiledSigningMaterial`].
impl CompiledSigningMaterial {
    /// Returns the RFC 9421 algorithm bound to this signing key.
    ///
    /// # Returns
    ///
    /// - `HttpSignatureAlgorithm` - Signing algorithm.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn algorithm(&self) -> HttpSignatureAlgorithm {
        match self {
            Self::HmacSha256(_) => HttpSignatureAlgorithm::HmacSha256,
            Self::HmacSha512(_) => HttpSignatureAlgorithm::HmacSha512,
            Self::Ed25519(_) => HttpSignatureAlgorithm::Ed25519,
        }
    }

    /// Signs canonical signature base `base` directly into 64-byte stack buffer `dst`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Canonical RFC 9421 signature-base bytes.
    /// - `&mut [MaybeUninit<u8>; ED25519_SIGNATURE_LEN]` - Uninitialized 64-byte stack destination.
    ///
    /// # Returns
    ///
    /// - `usize` - Written raw signature byte count (`32` or `64`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn sign_into(
        &self,
        base: &[u8],
        dst: &mut [MaybeUninit<u8>; ED25519_SIGNATURE_LEN],
    ) -> usize {
        match self {
            Self::HmacSha256(key) => {
                let tag: Tag = sign(key, base);
                let bytes: &[u8] = tag.as_ref();
                // SAFETY: `HMAC_SHA256_LEN == 32 <= ED25519_SIGNATURE_LEN == 64`.
                unsafe {
                    copy_nonoverlapping(
                        bytes.as_ptr(),
                        dst.as_mut_ptr().cast::<u8>(),
                        HMAC_SHA256_LEN,
                    );
                }
                HMAC_SHA256_LEN
            }
            Self::HmacSha512(key) => {
                let tag: Tag = sign(key, base);
                let bytes: &[u8] = tag.as_ref();
                // SAFETY: `HMAC_SHA512_LEN == 64 == ED25519_SIGNATURE_LEN`.
                unsafe {
                    copy_nonoverlapping(
                        bytes.as_ptr(),
                        dst.as_mut_ptr().cast::<u8>(),
                        HMAC_SHA512_LEN,
                    );
                }
                HMAC_SHA512_LEN
            }
            Self::Ed25519(kp) => {
                let sig: Signature = kp.sign(base);
                let bytes: &[u8] = sig.as_ref();
                // SAFETY: `ED25519_SIGNATURE_LEN == 64`.
                unsafe {
                    copy_nonoverlapping(
                        bytes.as_ptr(),
                        dst.as_mut_ptr().cast::<u8>(),
                        ED25519_SIGNATURE_LEN,
                    );
                }
                ED25519_SIGNATURE_LEN
            }
        }
    }
}

/// Key-ring compilation helpers for [`CompiledKeyRing`].
impl CompiledKeyRing {
    /// Compiles a slice of [`HttpSignatureKey`] entries into an immutable `O(1)` lookup map.
    ///
    /// # Arguments
    ///
    /// - `&[HttpSignatureKey]` - Raw keys to compile.
    /// - `Option<&CompiledResponseSigning>` - Optional response signing policy to pre-bind.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HttpSignatureError>` - Compiled key ring or validation error.
    pub(crate) fn compile(
        keys: &[HttpSignatureKey],
        response_signing: Option<&CompiledResponseSigning>,
    ) -> Result<Self, HttpSignatureError> {
        let mut map: HashMapXxHash3_64<Box<str>, CompiledKey> =
            HashMapXxHash3_64::with_capacity_and_hasher(keys.len(), BuildHasherDefault::default());
        for key in keys {
            let compiled: CompiledKey = CompiledKey::compile(key)?;
            let kid: Box<str> = key.get_key_id().as_str().into();
            if map.insert(kid, compiled).is_some() {
                return Err(HttpSignatureError::DuplicateKeyId);
            }
        }
        let bound_rs: Option<BoundResponseSigning> = match response_signing {
            Some(policy) => {
                let Some(entry) = map.get(policy.key_id.as_ref()) else {
                    return Err(HttpSignatureError::InvalidResponseSigningKey);
                };
                let Some(signer) = entry.to_signing_material() else {
                    return Err(HttpSignatureError::InvalidResponseSigningKey);
                };
                Some(BoundResponseSigning {
                    policy: policy.clone(),
                    signer,
                })
            }
            None => None,
        };
        Ok(Self {
            keys: map,
            response_signing: bound_rs,
        })
    }
}

/// Core compilation, key rotation, RFC 9421 verification, response signing, and telemetry for [`HttpSignatureEngine`].
impl HttpSignatureEngine {
    /// Compiles and validates `config` into an immutable, thread-safe [`HttpSignatureEngine`].
    ///
    /// # Arguments
    ///
    /// - `HttpSignatureConfig` - RFC 9421 HTTP Signatures policy configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HttpSignatureError>` - Compiled engine or validation error.
    pub fn compile(config: HttpSignatureConfig) -> Result<Self, HttpSignatureError> {
        let label: Option<Box<str>> = match config.get_label() {
            Some(lbl) => {
                if !is_valid_sf_key_simd(lbl.as_str()) {
                    return Err(HttpSignatureError::InvalidLabel);
                }
                Some(lbl.into_boxed_str())
            }
            None => None,
        };
        let mut required_vec: Vec<Box<str>> =
            Vec::with_capacity(config.get_required_components().len());
        for comp in config.get_required_components() {
            if !is_valid_component_id(comp.as_str()) {
                return Err(HttpSignatureError::InvalidComponent);
            }
            required_vec.push(comp.as_str().into());
        }
        let mut include_vec: Vec<Box<str>> =
            Vec::with_capacity(config.get_include_prefixes().len());
        for prefix in config.get_include_prefixes() {
            if !is_valid_path_prefix(prefix.as_str()) {
                return Err(HttpSignatureError::InvalidPrefix);
            }
            include_vec.push(normalize_prefix(prefix.as_str()));
        }
        let mut exempt_vec: Vec<Box<str>> = Vec::with_capacity(config.get_exempt_prefixes().len());
        for prefix in config.get_exempt_prefixes() {
            if !is_valid_path_prefix(prefix.as_str()) {
                return Err(HttpSignatureError::InvalidPrefix);
            }
            exempt_vec.push(normalize_prefix(prefix.as_str()));
        }
        let mut compiled_rules: Vec<CompiledPathRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            if !is_valid_path_prefix(rule.get_path_prefix().as_str()) {
                return Err(HttpSignatureError::InvalidPrefix);
            }
            let mut rule_comps: Vec<Box<str>> =
                Vec::with_capacity(rule.get_required_components().len());
            for comp in rule.get_required_components() {
                if !is_valid_component_id(comp.as_str()) {
                    return Err(HttpSignatureError::InvalidComponent);
                }
                rule_comps.push(comp.as_str().into());
            }
            compiled_rules.push(CompiledPathRule {
                prefix: normalize_prefix(rule.get_path_prefix().as_str()),
                mode: rule.get_mode(),
                required_components: rule_comps.into_boxed_slice(),
                bypass: rule.get_bypass(),
            });
        }
        compiled_rules.sort_by(|a: &CompiledPathRule, b: &CompiledPathRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let response_signing: Option<CompiledResponseSigning> = match config.get_response_signing()
        {
            Some(rs) => {
                if !is_valid_sf_key_simd(rs.get_label().as_str()) {
                    return Err(HttpSignatureError::InvalidLabel);
                }
                if rs.get_covered_components().len() > MAX_COVERED_COMPONENTS {
                    return Err(HttpSignatureError::InvalidComponent);
                }
                let mut covered: Vec<Box<str>> =
                    Vec::with_capacity(rs.get_covered_components().len());
                for comp in rs.get_covered_components() {
                    if !is_valid_component_id(comp.as_str()) {
                        return Err(HttpSignatureError::InvalidComponent);
                    }
                    covered.push(comp.as_str().into());
                }
                Some(CompiledResponseSigning {
                    label: rs.get_label().as_str().into(),
                    key_id: rs.get_key_id().as_str().into(),
                    covered_components: covered.into_boxed_slice(),
                    include_created: rs.get_include_created(),
                    expires_in_secs: rs.get_expires_in_secs(),
                    include_nonce: rs.get_include_nonce(),
                })
            }
            None => None,
        };
        let ring: CompiledKeyRing =
            CompiledKeyRing::compile(config.get_keys().as_slice(), response_signing.as_ref())?;
        let max_nonces_per_shard: usize =
            config.get_max_nonces().div_ceil(NONCE_SHARD_COUNT).max(1);
        let nonce_shards: Box<[NonceShard; NONCE_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| NonceShard {
                map: Mutex::new(HashMapXxHash3_64::with_hasher(BuildHasherDefault::default())),
            }));
        let mut path_rule_first_mask: [u64; 4] = [0u64; 4];
        let mut path_rule_has_root: bool = false;
        for rule in compiled_rules.iter() {
            if rule.prefix.as_ref() == "/" {
                path_rule_has_root = true;
            } else {
                prefix_mask_insert(&mut path_rule_first_mask, rule.prefix.as_bytes()[1]);
            }
        }
        let mut exempt_first_mask: [u64; 4] = [0u64; 4];
        let mut exempt_has_root: bool = false;
        for ex in exempt_vec.iter() {
            if ex.as_ref() == "/" {
                exempt_has_root = true;
            } else {
                prefix_mask_insert(&mut exempt_first_mask, ex.as_bytes()[1]);
            }
        }
        let mut include_first_mask: [u64; 4] = [0u64; 4];
        let mut include_has_root: bool = false;
        for inc in include_vec.iter() {
            if inc.as_ref() == "/" {
                include_has_root = true;
            } else {
                prefix_mask_insert(&mut include_first_mask, inc.as_bytes()[1]);
            }
        }
        let has_path_policy: bool =
            !compiled_rules.is_empty() || !exempt_vec.is_empty() || !include_vec.is_empty();
        let telemetry: Box<[HttpSignatureTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| HttpSignatureTelemetryStripe::default()));
        let engine_id: u64 = NEXT_ENGINE_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            inner: Arc::new(HttpSignatureEngineInner {
                engine_id,
                key_ring_generation: AtomicU64::new(1),
                key_ring: RwLock::new(Arc::new(ring)),
                mode: config.get_mode(),
                label,
                required_components: required_vec.into_boxed_slice(),
                max_clock_skew_secs: config.get_max_clock_skew_secs(),
                max_signature_age_secs: config.get_max_signature_age_secs(),
                require_created: config.get_require_created(),
                require_nonce: config.get_require_nonce(),
                max_nonces_per_shard,
                method_mask: config.get_method_mask(),
                include_prefixes: include_vec.into_boxed_slice(),
                exempt_prefixes: exempt_vec.into_boxed_slice(),
                path_rules: compiled_rules.into_boxed_slice(),
                has_path_policy,
                path_rule_first_mask,
                path_rule_has_root,
                exempt_first_mask,
                exempt_has_root,
                include_first_mask,
                include_has_root,
                response_signing,
                nonce_shards,
                telemetry,
            }),
        })
    }

    /// Atomically replaces the active key ring with `keys`, enabling zero-downtime key rotation.
    ///
    /// # Arguments
    ///
    /// - `Vec<HttpSignatureKey>` - Complete replacement key ring.
    ///
    /// # Returns
    ///
    /// - `Result<(), HttpSignatureError>` - `Ok(())` when compiled and swapped cleanly.
    pub fn rotate_keys(&self, keys: Vec<HttpSignatureKey>) -> Result<(), HttpSignatureError> {
        let Self { inner } = self;
        let compiled: CompiledKeyRing =
            CompiledKeyRing::compile(keys.as_slice(), inner.response_signing.as_ref())?;
        let next_ring: Arc<CompiledKeyRing> = Arc::new(compiled);
        let mut guard: RwLockWriteGuard<'_, Arc<CompiledKeyRing>> = inner
            .key_ring
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = next_ring;
        drop(guard);
        let _: u64 = inner.key_ring_generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Returns the number of keys currently loaded in the active key ring.
    ///
    /// # Returns
    ///
    /// - `usize` - Active key count.
    pub fn key_count(&self) -> usize {
        self.load_key_ring().keys.len()
    }

    /// Invokes `f` with a borrowed reference to the thread-cached [`CompiledKeyRing`] with zero atomic `Arc` RMWs on cache hit.
    ///
    /// # Arguments
    ///
    /// - `F` - Closure receiving `&CompiledKeyRing`.
    ///
    /// # Returns
    ///
    /// - `R` - Value returned by `f`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn with_key_ring<R, F>(&self, f: F) -> R
    where
        F: FnOnce(&CompiledKeyRing) -> R,
    {
        let Self { inner } = self;
        let current_gen: u64 = inner.key_ring_generation.load(Ordering::Acquire);
        let eid: u64 = inner.engine_id;
        THREAD_KEY_RING_CACHE.with(|cell: &RefCell<ThreadKeyRingCache>| {
            {
                let cache: Ref<'_, ThreadKeyRingCache> = cell.borrow();
                if let Some(ref cached) = cache.ring
                    && cache.engine_id == eid
                    && cache.generation == current_gen
                {
                    return f(cached.as_ref());
                }
            }
            Self::refresh_and_run_key_ring(inner, cell, eid, current_gen, f)
        })
    }

    /// Cold-path key-ring cache refresh invoked only on first access per thread or after key rotation.
    ///
    /// # Arguments
    ///
    /// - `&HttpSignatureEngineInner` - Engine inner state.
    /// - `&RefCell<ThreadKeyRingCache>` - Calling thread's cache cell.
    /// - `u64` - Engine identifier.
    /// - `u64` - Observed key-ring generation.
    /// - `F` - Closure receiving `&CompiledKeyRing`.
    ///
    /// # Returns
    ///
    /// - `R` - Value returned by `f`.
    #[cold]
    #[inline(never)]
    fn refresh_and_run_key_ring<R, F>(
        inner: &HttpSignatureEngineInner,
        cell: &RefCell<ThreadKeyRingCache>,
        eid: u64,
        current_gen: u64,
        f: F,
    ) -> R
    where
        F: FnOnce(&CompiledKeyRing) -> R,
    {
        let guard: RwLockReadGuard<'_, Arc<CompiledKeyRing>> = inner
            .key_ring
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let fresh: Arc<CompiledKeyRing> = Arc::clone(&guard);
        drop(guard);
        {
            let mut cache: RefMut<'_, ThreadKeyRingCache> = cell.borrow_mut();
            cache.engine_id = eid;
            cache.generation = current_gen;
            cache.ring = Some(Arc::clone(&fresh));
        }
        f(fresh.as_ref())
    }

    /// Loads the active immutable [`CompiledKeyRing`] using the lock-free thread-local snapshot cache.
    ///
    /// # Returns
    ///
    /// - `Arc<CompiledKeyRing>` - Active key-ring snapshot.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn load_key_ring(&self) -> Arc<CompiledKeyRing> {
        let Self { inner } = self;
        let current_gen: u64 = inner.key_ring_generation.load(Ordering::Acquire);
        let eid: u64 = inner.engine_id;
        THREAD_KEY_RING_CACHE.with(|cell: &RefCell<ThreadKeyRingCache>| {
            let mut cache: RefMut<'_, ThreadKeyRingCache> = cell.borrow_mut();
            if let Some(ref cached) = cache.ring
                && cache.engine_id == eid
                && cache.generation == current_gen
            {
                return Arc::clone(cached);
            }
            let guard: RwLockReadGuard<'_, Arc<CompiledKeyRing>> = inner
                .key_ring
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let fresh: Arc<CompiledKeyRing> = Arc::clone(&guard);
            drop(guard);
            cache.engine_id = eid;
            cache.generation = current_gen;
            cache.ring = Some(Arc::clone(&fresh));
            fresh
        })
    }

    /// Records rejection telemetry onto `stripe`.
    ///
    /// # Arguments
    ///
    /// - `&HttpSignatureTelemetryStripe` - Calling thread's telemetry stripe.
    /// - `HttpSignatureRejectReason` - Rejection classification.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn record_reject(stripe: &HttpSignatureTelemetryStripe, reason: HttpSignatureRejectReason) {
        let counter: &AtomicU64 = match reason {
            HttpSignatureRejectReason::MissingHeader => &stripe.rejected_missing,
            HttpSignatureRejectReason::MalformedHeader => &stripe.rejected_malformed,
            HttpSignatureRejectReason::UnknownKey => &stripe.rejected_unknown_key,
            HttpSignatureRejectReason::AlgorithmMismatch => &stripe.rejected_algorithm,
            HttpSignatureRejectReason::ExpiredOrFuture => &stripe.rejected_expired,
            HttpSignatureRejectReason::ReplayedNonce => &stripe.rejected_replay,
            HttpSignatureRejectReason::MissingComponent => &stripe.rejected_missing_component,
            HttpSignatureRejectReason::InvalidSignature => &stripe.rejected_signature,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Checks and inserts `(key_id, nonce)` into the 64-way sharded bounded replay-nonce cache.
    ///
    /// # Arguments
    ///
    /// - `&str` - Key identifier.
    /// - `&str` - Nonce value.
    /// - `u64` - Current Unix timestamp in seconds.
    /// - `u64` - Expiration Unix timestamp in seconds for this nonce entry.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the nonce is fresh and recorded; `false` when replayed.
    fn check_and_record_nonce(
        &self,
        key_id: &str,
        nonce: &str,
        now_secs: u64,
        exp_secs: u64,
    ) -> bool {
        let Self { inner } = self;
        let fp: u64 = nonce_fingerprint(key_id, nonce);
        let shard: &NonceShard = &inner.nonce_shards[(fp as usize) & NONCE_SHARD_MASK];
        let mut guard: MutexGuard<'_, HashMapXxHash3_64<u64, u64>> =
            shard.map.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&existing_exp) = guard.get(&fp)
            && existing_exp >= now_secs
        {
            return false;
        }
        if guard.len() >= inner.max_nonces_per_shard {
            guard.retain(|_: &u64, v: &mut u64| *v >= now_secs);
            if guard.len() >= inner.max_nonces_per_shard {
                guard.clear();
            }
        }
        let _: Option<u64> = guard.insert(fp, exp_secs);
        true
    }

    /// Resolves effective `(bypass, mode, required_components)` for request `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `(bool, HttpSignatureMode, &[Box<str>])` - Bypass flag, mode, and required component slice.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_path_policy(&self, path: &str) -> (bool, HttpSignatureMode, &[Box<str>]) {
        let Self { inner } = self;
        if !inner.has_path_policy {
            return (false, inner.mode, inner.required_components.as_ref());
        }
        let pb: &[u8] = path.as_bytes();
        let has_first: bool = pb.len() > 1;
        if !inner.path_rules.is_empty()
            && (inner.path_rule_has_root
                || (has_first && prefix_mask_contains(&inner.path_rule_first_mask, pb[1])))
        {
            for rule in inner.path_rules.iter() {
                if prefix_matches_path(rule.prefix.as_ref(), path) {
                    let req_comps: &[Box<str>] = if rule.required_components.is_empty() {
                        inner.required_components.as_ref()
                    } else {
                        rule.required_components.as_ref()
                    };
                    return (rule.bypass, rule.mode, req_comps);
                }
            }
        }
        if !inner.exempt_prefixes.is_empty()
            && (inner.exempt_has_root
                || (has_first && prefix_mask_contains(&inner.exempt_first_mask, pb[1])))
        {
            for exempt in inner.exempt_prefixes.iter() {
                if prefix_matches_path(exempt.as_ref(), path) {
                    return (true, inner.mode, inner.required_components.as_ref());
                }
            }
        }
        if !inner.include_prefixes.is_empty() {
            let mut matched: bool = false;
            if inner.include_has_root
                || (has_first && prefix_mask_contains(&inner.include_first_mask, pb[1]))
            {
                for inc in inner.include_prefixes.iter() {
                    if prefix_matches_path(inc.as_ref(), path) {
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                return (true, inner.mode, inner.required_components.as_ref());
            }
        }
        (false, inner.mode, inner.required_components.as_ref())
    }

    /// Verifies one parsed `Signature-Input` member against `request` and `sig_header` at `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `&ParsedSignatureInput<'_>` - Parsed `Signature-Input` member.
    /// - `&str` - Raw `Signature` header value.
    /// - `&[Box<str>]` - Required covered component identifiers.
    /// - `&CompiledKeyRing` - Active compiled key ring.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<VerifiedHttpSignature, HttpSignatureRejectReason>` - Verified metadata or structured failure.
    fn verify_parsed_member(
        &self,
        request: &Request,
        parsed: &ParsedSignatureInput<'_>,
        sig_header: &str,
        required_components: &[Box<str>],
        ring: &CompiledKeyRing,
        now_secs: u64,
    ) -> Result<VerifiedHttpSignature, HttpSignatureRejectReason> {
        let Self { inner } = self;
        let Some(b64_sig) = find_signature_b64(sig_header, parsed.label) else {
            return Err(HttpSignatureRejectReason::MalformedHeader);
        };
        let mut raw_sig_buf: [MaybeUninit<u8>; MAX_RAW_SIGNATURE_LEN] =
            [const { MaybeUninit::uninit() }; MAX_RAW_SIGNATURE_LEN];
        let Some(raw_sig_len) = base64_decode_into(b64_sig.as_bytes(), &mut raw_sig_buf) else {
            return Err(HttpSignatureRejectReason::MalformedHeader);
        };
        // SAFETY: `raw_sig_buf[..raw_sig_len]` was completely initialized by `base64_decode_into`.
        let raw_sig: &[u8] =
            unsafe { slice::from_raw_parts(raw_sig_buf.as_ptr().cast::<u8>(), raw_sig_len) };
        let Some(key) = ring.keys.get(parsed.key_id) else {
            return Err(HttpSignatureRejectReason::UnknownKey);
        };
        let key_alg: HttpSignatureAlgorithm = key.algorithm();
        if let Some(alg_str) = parsed.alg {
            let Some(declared_alg) = HttpSignatureAlgorithm::from_alg_str(alg_str) else {
                return Err(HttpSignatureRejectReason::AlgorithmMismatch);
            };
            if declared_alg != key_alg {
                return Err(HttpSignatureRejectReason::AlgorithmMismatch);
            }
        }
        if let Some(key_exp) = key.expires_at
            && now_secs > key_exp
        {
            return Err(HttpSignatureRejectReason::ExpiredOrFuture);
        }
        let skew: u64 = inner.max_clock_skew_secs;
        if inner.require_created && parsed.created.is_none() {
            return Err(HttpSignatureRejectReason::ExpiredOrFuture);
        }
        if let Some(created) = parsed.created {
            if created > now_secs.saturating_add(skew) {
                return Err(HttpSignatureRejectReason::ExpiredOrFuture);
            }
            if parsed.expires.is_none()
                && now_secs
                    > created
                        .saturating_add(inner.max_signature_age_secs)
                        .saturating_add(skew)
            {
                return Err(HttpSignatureRejectReason::ExpiredOrFuture);
            }
        }
        if let Some(expires) = parsed.expires {
            if let Some(created) = parsed.created
                && expires < created
            {
                return Err(HttpSignatureRejectReason::ExpiredOrFuture);
            }
            if now_secs > expires.saturating_add(skew) {
                return Err(HttpSignatureRejectReason::ExpiredOrFuture);
            }
        }
        let mut comp_arr: [&str; MAX_COVERED_COMPONENTS] = [""; MAX_COVERED_COMPONENTS];
        let Some(comp_count) = parse_covered_components(parsed.components_raw, &mut comp_arr)
        else {
            return Err(HttpSignatureRejectReason::MalformedHeader);
        };
        let covered: &[&str] = &comp_arr[..comp_count];
        for req_comp in required_components {
            let mut found: bool = false;
            for &c in covered {
                if c == req_comp.as_ref() {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(HttpSignatureRejectReason::MissingComponent);
            }
        }
        let mut stack_base: [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP] =
            [const { MaybeUninit::uninit() }; STACK_SIGNATURE_BASE_CAP];
        let mut stack_len: usize = 0;
        let mut heap_base: Option<SignatureBaseStorage> = None;
        for &comp in covered {
            if !append_request_component_line(
                request,
                comp,
                &mut stack_base,
                &mut stack_len,
                &mut heap_base,
            ) {
                return Err(HttpSignatureRejectReason::MissingComponent);
            }
        }
        append_base_bytes(
            &mut stack_base,
            &mut stack_len,
            &mut heap_base,
            SIG_PARAMS_LINE_PREFIX.as_bytes(),
        );
        append_base_bytes(
            &mut stack_base,
            &mut stack_len,
            &mut heap_base,
            parsed.signature_params_value.as_bytes(),
        );
        let base_bytes: &[u8] = signature_base_slice(&stack_base, stack_len, &heap_base);
        if !key.verify(base_bytes, raw_sig) {
            return Err(HttpSignatureRejectReason::InvalidSignature);
        }
        if inner.require_nonce && parsed.nonce.is_none() {
            return Err(HttpSignatureRejectReason::ReplayedNonce);
        }
        if let Some(nonce) = parsed.nonce {
            let exp_secs: u64 = parsed.expires.unwrap_or_else(|| {
                now_secs
                    .saturating_add(inner.max_signature_age_secs)
                    .saturating_add(skew)
            });
            if !self.check_and_record_nonce(parsed.key_id, nonce, now_secs, exp_secs) {
                return Err(HttpSignatureRejectReason::ReplayedNonce);
            }
        }
        let mut covered_owned: Vec<String> = Vec::with_capacity(comp_count);
        for &c in covered {
            covered_owned.push(c.to_owned());
        }
        Ok(VerifiedHttpSignature {
            label: parsed.label.to_owned(),
            key_id: parsed.key_id.to_owned(),
            algorithm: key_alg,
            created: parsed.created,
            expires: parsed.expires,
            nonce: parsed.nonce.map(str::to_owned),
            covered_components: covered_owned,
        })
    }

    /// Evaluates and verifies an incoming HTTP request at explicit timestamp `now_secs`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context receiving [`VerifiedHttpSignature`] on success.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<Option<VerifiedHttpSignature>, HttpSignatureRejectReason>` - `Ok(Some(_))` when verified, `Ok(None)` when bypassed/monitored, or `Err(reason)` when rejected in enforce mode.
    pub fn verify_request_at(
        &self,
        ctx: &mut Context,
        now_secs: u64,
    ) -> Result<Option<VerifiedHttpSignature>, HttpSignatureRejectReason> {
        let Self { inner } = self;
        let stripe: &HttpSignatureTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let request: &Request = ctx.get_request();
        if (method_to_mask(request.get_method()) & inner.method_mask) == 0 {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        let (bypass, mode, required_components): (bool, HttpSignatureMode, &[Box<str>]) =
            self.resolve_path_policy(request.get_path().as_str());
        if bypass {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        let headers: &RequestHeaders = request.get_headers();
        let (sig_input_opt, sig_opt): (Option<&str>, Option<&str>) =
            extract_sig_headers_fast(headers);
        if sig_input_opt.is_none()
            && sig_opt.is_none()
            && mode == HttpSignatureMode::VerifyIfPresent
        {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        let outcome: Result<VerifiedHttpSignature, HttpSignatureRejectReason> =
            match (sig_input_opt, sig_opt) {
                (Some(sig_input_hdr), Some(sig_hdr)) => {
                    self.with_key_ring(|ring: &CompiledKeyRing| {
                        let mut members: [&str; 8] = [""; 8];
                        let member_count: usize =
                            split_signature_input_members(sig_input_hdr, &mut members);
                        if member_count == 0 {
                            Err(HttpSignatureRejectReason::MalformedHeader)
                        } else {
                            let mut matched_any: bool = false;
                            let mut last_err: HttpSignatureRejectReason =
                                HttpSignatureRejectReason::MalformedHeader;
                            let mut verified_res: Option<VerifiedHttpSignature> = None;
                            for &member in &members[..member_count] {
                                let Some(parsed) = parse_signature_input_member(member) else {
                                    last_err = HttpSignatureRejectReason::MalformedHeader;
                                    continue;
                                };
                                if let Some(ref req_lbl) = inner.label
                                    && parsed.label != req_lbl.as_ref()
                                {
                                    continue;
                                }
                                matched_any = true;
                                match self.verify_parsed_member(
                                    request,
                                    &parsed,
                                    sig_hdr,
                                    required_components,
                                    ring,
                                    now_secs,
                                ) {
                                    Ok(v) => {
                                        verified_res = Some(v);
                                        break;
                                    }
                                    Err(err) => {
                                        last_err = err;
                                    }
                                }
                            }
                            if let Some(v) = verified_res {
                                Ok(v)
                            } else if !matched_any {
                                Err(HttpSignatureRejectReason::MissingHeader)
                            } else {
                                Err(last_err)
                            }
                        }
                    })
                }
                _ => Err(HttpSignatureRejectReason::MissingHeader),
            };
        match outcome {
            Ok(verified) => {
                stripe.verified.fetch_add(1, Ordering::Relaxed);
                store_verified_attr_reusing_slot(ctx, &verified);
                Ok(Some(verified))
            }
            Err(reason) => {
                Self::record_reject(stripe, reason);
                if mode == HttpSignatureMode::Monitor {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
                Err(reason)
            }
        }
    }

    /// Evaluates and verifies an incoming HTTP request using the monotonic server clock.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Result<Option<VerifiedHttpSignature>, HttpSignatureRejectReason>` - Verification result.
    #[inline]
    pub fn verify_request(
        &self,
        ctx: &mut Context,
    ) -> Result<Option<VerifiedHttpSignature>, HttpSignatureRejectReason> {
        self.verify_request_at(ctx, current_unix_secs())
    }

    /// Zero-future synchronous evaluation entry point invoked by [`HttpSignaturesRequestHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when a `401` rejection was staged.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        match self.verify_request(ctx) {
            Ok(_) => Some(Status::Continue),
            Err(reason) => {
                store_pending_reject(ctx, reason);
                None
            }
        }
    }

    /// Emits a `401 Unauthorized` (`WWW-Authenticate: Signature`) rejection onto `stream` using frozen H1.1 wire bytes or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    /// - `HttpSignatureRejectReason` - Rejection classification.
    pub(crate) async fn emit_reject_response(
        stream: &mut Stream,
        ctx: &mut Context,
        reason: HttpSignatureRejectReason,
    ) {
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = reason.wire_frame(is_head);
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(HttpStatus::Unauthorized.code())
            .set_header(HEADER_WWW_AUTHENTICATE, WWW_AUTH_SIGNATURE)
            .set_header(CONTENT_TYPE, CONTENT_TYPE_JSON)
            .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
        if is_head {
            resp.set_body(Vec::new());
        } else {
            resp.set_body(reason.json_body());
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Formats `Signature-Input` and `Signature` headers for `request` according to `params`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Request to sign.
    /// - `&HttpSignatureSignParams` - Label, key ID, covered components, timestamps, and optional nonce.
    ///
    /// # Returns
    ///
    /// - `Option<HttpSignatureHeaderPair>` - Formatted header pair, or `None` if key/components are invalid or missing.
    pub fn sign_request_headers(
        &self,
        request: &Request,
        params: &HttpSignatureSignParams,
    ) -> Option<HttpSignatureHeaderPair> {
        let label: &str = params.get_label().as_str();
        let key_id: &str = params.get_key_id().as_str();
        let covered_owned: &Vec<String> = params.get_covered_components();
        if !is_valid_sf_key_simd(label) || covered_owned.len() > MAX_COVERED_COMPONENTS {
            return None;
        }
        let ring: Arc<CompiledKeyRing> = self.load_key_ring();
        let key: &CompiledKey = ring.keys.get(key_id)?;
        let mut comp_refs: [&str; MAX_COVERED_COMPONENTS] = [""; MAX_COVERED_COMPONENTS];
        let mut comp_count: usize = 0;
        for comp in covered_owned {
            comp_refs[comp_count] = comp.as_str();
            comp_count += 1;
        }
        let covered_components: &[&str] = &comp_refs[..comp_count];
        let nonce_owned: Option<String> = params.get_nonce();
        let sig_params_value: String = Self::format_signature_params(
            covered_components,
            key_id,
            key.algorithm(),
            params.get_created(),
            params.get_expires(),
            nonce_owned.as_deref(),
        );
        let mut stack_base: [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP] =
            [const { MaybeUninit::uninit() }; STACK_SIGNATURE_BASE_CAP];
        let mut stack_len: usize = 0;
        let mut heap_base: Option<SignatureBaseStorage> = None;
        for &comp in covered_components {
            if !is_valid_component_id(comp)
                || !append_request_component_line(
                    request,
                    comp,
                    &mut stack_base,
                    &mut stack_len,
                    &mut heap_base,
                )
            {
                return None;
            }
        }
        append_base_bytes(
            &mut stack_base,
            &mut stack_len,
            &mut heap_base,
            SIG_PARAMS_LINE_PREFIX.as_bytes(),
        );
        append_base_bytes(
            &mut stack_base,
            &mut stack_len,
            &mut heap_base,
            sig_params_value.as_bytes(),
        );
        let base_bytes: &[u8] = signature_base_slice(&stack_base, stack_len, &heap_base);
        Self::finish_header_pair(label, key, &sig_params_value, base_bytes)
    }

    /// Formats the RFC 9421 `@signature-params` value `(<components>);keyid=...;alg=...`.
    ///
    /// # Arguments
    ///
    /// - `&[&str]` - Covered component identifiers.
    /// - `&str` - Key ID string.
    /// - `HttpSignatureAlgorithm` - Signing algorithm.
    /// - `Option<u64>` - Optional `created` timestamp.
    /// - `Option<u64>` - Optional `expires` timestamp.
    /// - `Option<&str>` - Optional `nonce` parameter.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted `@signature-params` string.
    fn format_signature_params(
        covered_components: &[&str],
        key_id: &str,
        algorithm: HttpSignatureAlgorithm,
        created: Option<u64>,
        expires: Option<u64>,
        nonce: Option<&str>,
    ) -> String {
        let mut out: String = String::with_capacity(128);
        out.push('(');
        let mut first: bool = true;
        for &comp in covered_components {
            if !first {
                out.push(' ');
            }
            first = false;
            out.push('"');
            out.push_str(comp);
            out.push('"');
        }
        out.push(')');
        if let Some(c) = created {
            let mut num_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
            out.push(';');
            out.push_str(PARAM_CREATED);
            out.push('=');
            out.push_str(format_u64_into(c, &mut num_buf));
        }
        if let Some(e) = expires {
            let mut num_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
            out.push(';');
            out.push_str(PARAM_EXPIRES);
            out.push('=');
            out.push_str(format_u64_into(e, &mut num_buf));
        }
        out.push(';');
        out.push_str(PARAM_KEYID);
        out.push_str("=\"");
        out.push_str(key_id);
        out.push('"');
        out.push(';');
        out.push_str(PARAM_ALG);
        out.push_str("=\"");
        out.push_str(algorithm.as_str());
        out.push('"');
        if let Some(n) = nonce {
            out.push(';');
            out.push_str(PARAM_NONCE);
            out.push_str("=\"");
            out.push_str(n);
            out.push('"');
        }
        out
    }

    /// Implements the `format_header_pair_from_raw` operation on [`HttpSignatureEngine`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Shared reference to a `str`.
    /// - `&str` - Shared reference to a `str`.
    /// - `&[u8]` - Shared reference to a `[u8]`.
    ///
    /// # Returns
    ///
    /// - `HttpSignatureHeaderPair` - A `HttpSignatureHeaderPair` value.
    fn format_header_pair_from_raw(
        label: &str,
        sig_params_value: &str,
        raw_slice: &[u8],
    ) -> HttpSignatureHeaderPair {
        let mut b64_buf: [MaybeUninit<u8>; B64_LEN_64] =
            [const { MaybeUninit::uninit() }; B64_LEN_64];
        let b64_str: &str = base64_encode_into(raw_slice, &mut b64_buf);
        let mut sig_input: String = String::with_capacity(label.len() + 1 + sig_params_value.len());
        sig_input.push_str(label);
        sig_input.push('=');
        sig_input.push_str(sig_params_value);
        let mut sig_hdr: String = String::with_capacity(label.len() + 3 + b64_str.len());
        sig_hdr.push_str(label);
        sig_hdr.push_str("=:");
        sig_hdr.push_str(b64_str);
        sig_hdr.push(':');
        HttpSignatureHeaderPair {
            signature_input: sig_input,
            signature: sig_hdr,
        }
    }

    /// Computes raw signature bytes, Base64-encodes them onto the stack, and formats both RFC 9421 headers.
    ///
    /// # Arguments
    ///
    /// - `&str` - Signature dictionary label.
    /// - `&CompiledKey` - Signing key.
    /// - `&str` - Preformatted `@signature-params` value.
    /// - `&[u8]` - Canonical signature-base bytes.
    ///
    /// # Returns
    ///
    /// - `Option<HttpSignatureHeaderPair>` - Formatted header pair.
    fn finish_header_pair(
        label: &str,
        key: &CompiledKey,
        sig_params_value: &str,
        base_bytes: &[u8],
    ) -> Option<HttpSignatureHeaderPair> {
        let mut raw_buf: [MaybeUninit<u8>; ED25519_SIGNATURE_LEN] =
            [const { MaybeUninit::uninit() }; ED25519_SIGNATURE_LEN];
        let raw_len: usize = key.sign_into(base_bytes, &mut raw_buf)?;
        // SAFETY: `raw_buf[..raw_len]` was initialized by `CompiledKey::sign_into`.
        let raw_slice: &[u8] =
            unsafe { slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), raw_len) };
        Some(Self::format_header_pair_from_raw(
            label,
            sig_params_value,
            raw_slice,
        ))
    }

    /// Signs the outgoing HTTP response in `ctx` at timestamp `now_secs` when response signing is enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `Signature-Input` and `Signature` headers were attached to the response.
    pub fn sign_response_at(&self, ctx: &mut Context, now_secs: u64) -> bool {
        let Self { inner } = self;
        let signed: bool = self.with_key_ring(|ring: &CompiledKeyRing| {
            let Some(ref bound) = ring.response_signing else {
                return false;
            };
            let rs: &CompiledResponseSigning = &bound.policy;
            let signer: &CompiledSigningMaterial = &bound.signer;
            let mut comp_refs: [&str; MAX_COVERED_COMPONENTS] = [""; MAX_COVERED_COMPONENTS];
            let mut comp_count: usize = 0;
            let resp: &Response = ctx.get_response();
            let mut stack_base: [MaybeUninit<u8>; STACK_SIGNATURE_BASE_CAP] =
                [const { MaybeUninit::uninit() }; STACK_SIGNATURE_BASE_CAP];
            let mut stack_len: usize = 0;
            let mut heap_base: Option<SignatureBaseStorage> = None;
            for comp in rs.covered_components.iter() {
                if append_response_component_line(
                    resp,
                    comp.as_ref(),
                    &mut stack_base,
                    &mut stack_len,
                    &mut heap_base,
                ) {
                    comp_refs[comp_count] = comp.as_ref();
                    comp_count += 1;
                }
            }
            let created: Option<u64> = if rs.include_created {
                Some(now_secs)
            } else {
                None
            };
            let expires: Option<u64> = rs
                .expires_in_secs
                .map(|ttl: u64| now_secs.saturating_add(ttl));
            let mut nonce_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
            let nonce_opt: Option<&str> = if rs.include_nonce {
                let seq: u64 = RESPONSE_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
                Some(format_u64_into(seq, &mut nonce_buf))
            } else {
                None
            };
            let mut created_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
            let created_str: Option<&str> =
                created.map(|c: u64| format_u64_into(c, &mut created_buf));
            let mut expires_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
            let expires_str: Option<&str> =
                expires.map(|e: u64| format_u64_into(e, &mut expires_buf));
            let alg_str: &str = signer.algorithm().as_str();
            let mut total_input_len: usize = rs.label.len() + 3;
            let mut cidx: usize = 0;
            while cidx < comp_count {
                if cidx > 0 {
                    total_input_len += 1;
                }
                total_input_len += comp_refs[cidx].len() + 2;
                cidx += 1;
            }
            if let Some(cs) = created_str {
                total_input_len += 2 + PARAM_CREATED.len() + cs.len();
            }
            if let Some(es) = expires_str {
                total_input_len += 2 + PARAM_EXPIRES.len() + es.len();
            }
            total_input_len +=
                4 + PARAM_KEYID.len() + rs.key_id.len() + 4 + PARAM_ALG.len() + alg_str.len();
            if let Some(ns) = nonce_opt {
                total_input_len += 4 + PARAM_NONCE.len() + ns.len();
            }
            if total_input_len <= STACK_SIG_PARAMS_CAP
                && rs.label.len() + 3 + B64_LEN_64 <= STACK_SIG_HEADER_CAP
            {
                let mut input_stack: [MaybeUninit<u8>; STACK_SIG_PARAMS_CAP] =
                    [const { MaybeUninit::uninit() }; STACK_SIG_PARAMS_CAP];
                let mut input_pos: usize = 0;
                write_stack_bytes(&mut input_stack, &mut input_pos, rs.label.as_bytes());
                write_stack_bytes(&mut input_stack, &mut input_pos, b"=");
                let params_start: usize = input_pos;
                write_stack_bytes(&mut input_stack, &mut input_pos, b"(");
                let mut widx: usize = 0;
                while widx < comp_count {
                    if widx > 0 {
                        write_stack_bytes(&mut input_stack, &mut input_pos, b" ");
                    }
                    write_stack_bytes(&mut input_stack, &mut input_pos, b"\"");
                    write_stack_bytes(&mut input_stack, &mut input_pos, comp_refs[widx].as_bytes());
                    write_stack_bytes(&mut input_stack, &mut input_pos, b"\"");
                    widx += 1;
                }
                write_stack_bytes(&mut input_stack, &mut input_pos, b")");
                if let Some(cs) = created_str {
                    write_stack_bytes(&mut input_stack, &mut input_pos, b";");
                    write_stack_bytes(&mut input_stack, &mut input_pos, PARAM_CREATED.as_bytes());
                    write_stack_bytes(&mut input_stack, &mut input_pos, b"=");
                    write_stack_bytes(&mut input_stack, &mut input_pos, cs.as_bytes());
                }
                if let Some(es) = expires_str {
                    write_stack_bytes(&mut input_stack, &mut input_pos, b";");
                    write_stack_bytes(&mut input_stack, &mut input_pos, PARAM_EXPIRES.as_bytes());
                    write_stack_bytes(&mut input_stack, &mut input_pos, b"=");
                    write_stack_bytes(&mut input_stack, &mut input_pos, es.as_bytes());
                }
                write_stack_bytes(&mut input_stack, &mut input_pos, b";");
                write_stack_bytes(&mut input_stack, &mut input_pos, PARAM_KEYID.as_bytes());
                write_stack_bytes(&mut input_stack, &mut input_pos, b"=\"");
                write_stack_bytes(&mut input_stack, &mut input_pos, rs.key_id.as_bytes());
                write_stack_bytes(&mut input_stack, &mut input_pos, b"\";");
                write_stack_bytes(&mut input_stack, &mut input_pos, PARAM_ALG.as_bytes());
                write_stack_bytes(&mut input_stack, &mut input_pos, b"=\"");
                write_stack_bytes(&mut input_stack, &mut input_pos, alg_str.as_bytes());
                write_stack_bytes(&mut input_stack, &mut input_pos, b"\"");
                if let Some(ns) = nonce_opt {
                    write_stack_bytes(&mut input_stack, &mut input_pos, b";");
                    write_stack_bytes(&mut input_stack, &mut input_pos, PARAM_NONCE.as_bytes());
                    write_stack_bytes(&mut input_stack, &mut input_pos, b"=\"");
                    write_stack_bytes(&mut input_stack, &mut input_pos, ns.as_bytes());
                    write_stack_bytes(&mut input_stack, &mut input_pos, b"\"");
                }
                // SAFETY: `input_stack[..input_pos]` was initialized from valid ASCII/UTF-8 slices.
                let full_input_slice: &[u8] =
                    unsafe { slice::from_raw_parts(input_stack.as_ptr().cast::<u8>(), input_pos) };
                append_base_bytes(
                    &mut stack_base,
                    &mut stack_len,
                    &mut heap_base,
                    SIG_PARAMS_LINE_PREFIX.as_bytes(),
                );
                append_base_bytes(
                    &mut stack_base,
                    &mut stack_len,
                    &mut heap_base,
                    &full_input_slice[params_start..],
                );
                let base_bytes: &[u8] = signature_base_slice(&stack_base, stack_len, &heap_base);
                let mut raw_buf: [MaybeUninit<u8>; ED25519_SIGNATURE_LEN] =
                    [const { MaybeUninit::uninit() }; ED25519_SIGNATURE_LEN];
                let raw_len: usize = signer.sign_into(base_bytes, &mut raw_buf);
                // SAFETY: `raw_buf[..raw_len]` was initialized by `CompiledSigningMaterial::sign_into`.
                let raw_slice: &[u8] =
                    unsafe { slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), raw_len) };
                let mut b64_buf: [MaybeUninit<u8>; B64_LEN_64] =
                    [const { MaybeUninit::uninit() }; B64_LEN_64];
                let b64_str: &str = base64_encode_into(raw_slice, &mut b64_buf);
                let mut sig_hdr_stack: [MaybeUninit<u8>; STACK_SIG_HEADER_CAP] =
                    [const { MaybeUninit::uninit() }; STACK_SIG_HEADER_CAP];
                let mut sig_pos: usize = 0;
                write_stack_bytes(&mut sig_hdr_stack, &mut sig_pos, rs.label.as_bytes());
                write_stack_bytes(&mut sig_hdr_stack, &mut sig_pos, b"=:");
                write_stack_bytes(&mut sig_hdr_stack, &mut sig_pos, b64_str.as_bytes());
                write_stack_bytes(&mut sig_hdr_stack, &mut sig_pos, b":");
                // SAFETY: Both stack buffers contain valid ASCII/UTF-8 bytes.
                let (sig_input_str, sig_hdr_str): (&str, &str) = unsafe {
                    (
                        from_utf8_unchecked(full_input_slice),
                        from_utf8_unchecked(slice::from_raw_parts(
                            sig_hdr_stack.as_ptr().cast::<u8>(),
                            sig_pos,
                        )),
                    )
                };
                let resp_hdrs: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
                set_response_header_reusing_slot(resp_hdrs, HEADER_SIGNATURE_INPUT, sig_input_str);
                set_response_header_reusing_slot(resp_hdrs, HEADER_SIGNATURE, sig_hdr_str);
                return true;
            }
            let sig_params_value: String = Self::format_signature_params(
                &comp_refs[..comp_count],
                rs.key_id.as_ref(),
                signer.algorithm(),
                created,
                expires,
                nonce_opt,
            );
            append_base_bytes(
                &mut stack_base,
                &mut stack_len,
                &mut heap_base,
                SIG_PARAMS_LINE_PREFIX.as_bytes(),
            );
            append_base_bytes(
                &mut stack_base,
                &mut stack_len,
                &mut heap_base,
                sig_params_value.as_bytes(),
            );
            let base_bytes: &[u8] = signature_base_slice(&stack_base, stack_len, &heap_base);
            let mut raw_buf: [MaybeUninit<u8>; ED25519_SIGNATURE_LEN] =
                [const { MaybeUninit::uninit() }; ED25519_SIGNATURE_LEN];
            let raw_len: usize = signer.sign_into(base_bytes, &mut raw_buf);
            // SAFETY: `raw_buf[..raw_len]` was initialized by `CompiledSigningMaterial::sign_into`.
            let raw_slice: &[u8] =
                unsafe { slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), raw_len) };
            let pair: HttpSignatureHeaderPair =
                Self::format_header_pair_from_raw(rs.label.as_ref(), &sig_params_value, raw_slice);
            let resp_hdrs: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            set_response_header_reusing_slot(
                resp_hdrs,
                HEADER_SIGNATURE_INPUT,
                pair.get_signature_input().as_str(),
            );
            set_response_header_reusing_slot(
                resp_hdrs,
                HEADER_SIGNATURE,
                pair.get_signature().as_str(),
            );
            true
        });
        if signed {
            let stripe: &HttpSignatureTelemetryStripe =
                &inner.telemetry[current_telemetry_stripe()];
            stripe.responses_signed.fetch_add(1, Ordering::Relaxed);
        }
        signed
    }

    /// Signs the outgoing HTTP response in `ctx` using the monotonic server clock.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when response signature headers were emitted.
    #[inline]
    pub fn sign_response(&self, ctx: &mut Context) -> bool {
        self.sign_response_at(ctx, current_unix_secs())
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into one snapshot.
    ///
    /// # Returns
    ///
    /// - `HttpSignatureMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> HttpSignatureMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: HttpSignatureMetricsSnapshot = HttpSignatureMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.verified += stripe.verified.load(Ordering::Relaxed);
            snap.rejected_missing += stripe.rejected_missing.load(Ordering::Relaxed);
            snap.rejected_malformed += stripe.rejected_malformed.load(Ordering::Relaxed);
            snap.rejected_unknown_key += stripe.rejected_unknown_key.load(Ordering::Relaxed);
            snap.rejected_algorithm += stripe.rejected_algorithm.load(Ordering::Relaxed);
            snap.rejected_expired += stripe.rejected_expired.load(Ordering::Relaxed);
            snap.rejected_replay += stripe.rejected_replay.load(Ordering::Relaxed);
            snap.rejected_missing_component +=
                stripe.rejected_missing_component.load(Ordering::Relaxed);
            snap.rejected_signature += stripe.rejected_signature.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.responses_signed += stripe.responses_signed.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.verified.store(0, Ordering::Relaxed);
            stripe.rejected_missing.store(0, Ordering::Relaxed);
            stripe.rejected_malformed.store(0, Ordering::Relaxed);
            stripe.rejected_unknown_key.store(0, Ordering::Relaxed);
            stripe.rejected_algorithm.store(0, Ordering::Relaxed);
            stripe.rejected_expired.store(0, Ordering::Relaxed);
            stripe.rejected_replay.store(0, Ordering::Relaxed);
            stripe
                .rejected_missing_component
                .store(0, Ordering::Relaxed);
            stripe.rejected_signature.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
            stripe.responses_signed.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and helper facade for [`HttpSignaturesPlugin`].
impl HttpSignaturesPlugin {
    /// Compiles and installs the global [`HttpSignatureEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `HttpSignatureConfig` - RFC 9421 HTTP Signatures configuration.
    ///
    /// # Returns
    ///
    /// - `Result<HttpSignatureEngine, HttpSignatureError>` - Installed engine handle or error.
    pub fn init(config: HttpSignatureConfig) -> Result<HttpSignatureEngine, HttpSignatureError> {
        let engine: HttpSignatureEngine = HttpSignatureEngine::compile(config)?;
        HTTP_SIGNATURES_ENGINE
            .set(engine.clone())
            .map_err(|_: HttpSignatureEngine| HttpSignatureError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether [`HttpSignaturesPlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline]
    pub fn is_initialized() -> bool {
        HTTP_SIGNATURES_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the global [`HttpSignatureEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<HttpSignatureEngine>` - Global engine handle or `None`.
    #[inline]
    pub fn engine() -> Option<HttpSignatureEngine> {
        HTTP_SIGNATURES_ENGINE.get().cloned()
    }

    /// Rotates the global engine's active key ring atomically when initialized.
    ///
    /// # Arguments
    ///
    /// - `Vec<HttpSignatureKey>` - Replacement key ring.
    ///
    /// # Returns
    ///
    /// - `Result<(), HttpSignatureError>` - `Ok(())` when rotated cleanly or uninitialized.
    pub fn rotate_keys(keys: Vec<HttpSignatureKey>) -> Result<(), HttpSignatureError> {
        if let Some(engine) = HTTP_SIGNATURES_ENGINE.get() {
            engine.rotate_keys(keys)?;
        }
        Ok(())
    }

    /// Reads the [`VerifiedHttpSignature`] metadata attached to `ctx`, if the request was verified.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<VerifiedHttpSignature>` - Cloned verified signature metadata, or `None`.
    pub fn verified_signature(ctx: &Context) -> Option<VerifiedHttpSignature> {
        read_verified_attr_fast(ctx)
    }

    /// Returns aggregated telemetry counters from the global engine (zeros when uninitialized).
    ///
    /// # Returns
    ///
    /// - `HttpSignatureMetricsSnapshot` - Aggregated telemetry snapshot.
    pub fn metrics() -> HttpSignatureMetricsSnapshot {
        HTTP_SIGNATURES_ENGINE.get().map_or_else(
            HttpSignatureMetricsSnapshot::default,
            HttpSignatureEngine::metrics,
        )
    }

    /// Resets all global telemetry counters when initialized.
    pub fn reset_metrics() {
        if let Some(engine) = HTTP_SIGNATURES_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`HttpSignaturesRequestHook`] at priority `-61`.
impl ServerHook for HttpSignaturesRequestHook {
    /// Zero-future synchronous fast path verifying incoming RFC 9421 signatures without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when a `401` rejection is staged.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = HTTP_SIGNATURES_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_request_sync(ctx)
    }

    /// Constructs [`HttpSignaturesRequestHook`] for async `401` wire delivery.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Emits a staged `401 Unauthorized` response or evaluates directly when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after emitting `401`, or [`Status::Continue`] when allowed.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = HTTP_SIGNATURES_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(reason) = take_pending_reject(ctx) {
            HttpSignatureEngine::emit_reject_response(stream, ctx, reason).await;
            return Status::Reject;
        }
        match engine.verify_request(ctx) {
            Ok(_) => Status::Continue,
            Err(reason) => {
                HttpSignatureEngine::emit_reject_response(stream, ctx, reason).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`HttpSignaturesResponseHook`] at priority `-41`.
impl ServerHook for HttpSignaturesResponseHook {
    /// Zero-future synchronous fast path signing outgoing HTTP responses per RFC 9421.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = HTTP_SIGNATURES_ENGINE.get() {
            let _: bool = engine.sign_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`HttpSignaturesResponseHook`] for async fallback invocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Async fallback handler signing outgoing HTTP responses per RFC 9421.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = HTTP_SIGNATURES_ENGINE.get() {
            let _: bool = engine.sign_response(ctx);
        }
        Status::Continue
    }
}
