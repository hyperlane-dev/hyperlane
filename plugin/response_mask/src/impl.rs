use super::*;

/// Implements [`Display`] for [`ResponseMaskError`].
impl Display for ResponseMaskError {
    /// Formats a human-readable validation or lifecycle error description.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxScanBytes => formatter.write_str(ERR_INVALID_MAX_SCAN_BYTES),
            Self::InvalidPathRule(rule) => {
                write!(formatter, "invalid response-mask path exclusion: {rule}")
            }
            Self::InvalidContentType(mime) => {
                write!(formatter, "invalid response-mask content-type rule: {mime}")
            }
            Self::InvalidHeaderName(name) => {
                write!(formatter, "invalid response-mask header name: {name}")
            }
            Self::InvalidJsonField(field) => {
                write!(formatter, "invalid response-mask JSON field name: {field}")
            }
            Self::InvalidReplacement(text) => {
                write!(formatter, "invalid response-mask replacement text: {text}")
            }
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ResponseMaskError`].
impl Error for ResponseMaskError {}

/// Inherent helpers for [`PrefixMask256`].
impl PrefixMask256 {
    /// Records `byte` into the 256-bit prefilter bitset.
    ///
    /// # Arguments
    ///
    /// - `u8` - Byte value to mark present.
    #[inline]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let shift: u32 = u32::from(byte & 63);
        bits[lane] |= 1u64 << shift;
    }

    /// Reports whether `byte` is present in the 256-bit prefilter bitset.
    ///
    /// # Arguments
    ///
    /// - `u8` - Byte value to test.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the bit for `byte` is set.
    #[inline]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let shift: u32 = u32::from(byte & 63);
        ((bits[lane] >> shift) & 1) != 0
    }
}

/// Inherent helpers for [`JsonFieldMatcher`].
impl JsonFieldMatcher {
    /// Compiles a deduplicated lowercase list of sensitive JSON field names into O(1) bitmasks.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Validated lowercase JSON field names.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled case-insensitive field matcher.
    pub(crate) fn compile(mut normalized: Vec<String>) -> Self {
        normalized.sort_unstable();
        normalized.dedup();
        normalized.sort_unstable_by(|a: &String, b: &String| {
            a.len().cmp(&b.len()).then_with(|| a.cmp(b))
        });
        let mut first_byte_mask: PrefixMask256 = PrefixMask256::default();
        let mut len_mask: u64 = 0;
        let mut fields: Vec<Box<str>> = Vec::with_capacity(normalized.len());
        for field in normalized {
            let bytes: &[u8] = field.as_bytes();
            first_byte_mask.insert(bytes[0]);
            len_mask |= length_mask_bit(bytes.len());
            fields.push(field.into_boxed_str());
        }
        Self {
            first_byte_mask,
            len_mask,
            fields: fields.into_boxed_slice(),
        }
    }

    /// Reports whether `key_bytes` matches any configured sensitive JSON key case-insensitively.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Unescaped JSON property key bytes.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `key_bytes` matches a configured field name.
    #[inline]
    pub(crate) fn matches(&self, key_bytes: &[u8]) -> bool {
        let Self {
            first_byte_mask,
            len_mask,
            fields,
        } = self;
        let len: usize = key_bytes.len();
        if (*len_mask & length_mask_bit(len)) == 0 {
            return false;
        }
        let first_lower: u8 = key_bytes[0].to_ascii_lowercase();
        if !first_byte_mask.contains(first_lower) {
            return false;
        }
        for candidate in fields.iter() {
            let cand_bytes: &[u8] = candidate.as_bytes();
            if cand_bytes.len() > len {
                break;
            }
            if cand_bytes.len() == len && key_bytes.eq_ignore_ascii_case(cand_bytes) {
                return true;
            }
        }
        false
    }
}

/// Inherent helpers for [`BodyScanCounts`].
impl BodyScanCounts {
    /// Returns the total number of body redaction findings across all detectors.
    ///
    /// # Returns
    ///
    /// - `u32` - Sum of PAN, SSN, email, JWT, and JSON field findings.
    #[inline]
    pub(crate) fn total(&self) -> u32 {
        let Self {
            pan,
            ssn,
            email,
            jwt,
            json_field,
        } = self;
        pan.saturating_add(*ssn)
            .saturating_add(*email)
            .saturating_add(*jwt)
            .saturating_add(*json_field)
    }
}

/// Inherent helpers for [`ResponseMaskEngineInner`].
impl ResponseMaskEngineInner {
    /// Returns the active thread's cache-line-isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&ResponseMaskTelemetryStripe` - Per-thread atomic counters.
    #[inline]
    pub(crate) fn stripe(&self) -> &ResponseMaskTelemetryStripe {
        let Self {
            telemetry_stripes, ..
        } = self;
        &telemetry_stripes[current_telemetry_stripe_index()]
    }

    /// Reports whether `path` is excluded by `excluded_paths` or `excluded_prefixes`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the path bypasses response masking.
    #[inline]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_root_exact,
            excluded_exact_mask,
            excluded_exact_len_mask,
            excluded_exact_small,
            excluded_exact_set,
            excluded_prefix_mask,
            excluded_root_prefix,
            excluded_prefixes,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let normalized: &str = if path.len() > 1 {
            let trimmed: &str = path.trim_end_matches('/');
            if trimmed.is_empty() { "/" } else { trimmed }
        } else {
            path
        };
        let norm_bytes: &[u8] = normalized.as_bytes();
        let norm_len: usize = norm_bytes.len();
        if norm_len <= 1 {
            if *excluded_root_exact || (*excluded_root_prefix && normalized.starts_with('/')) {
                return true;
            }
            return false;
        }
        let first_after_slash: u8 = norm_bytes[1];
        if (*excluded_exact_len_mask & length_mask_bit(norm_len)) != 0
            && excluded_exact_mask.contains(first_after_slash)
        {
            if let Some(set) = excluded_exact_set {
                if set.contains(normalized) {
                    return true;
                }
            } else {
                for candidate in excluded_exact_small.iter() {
                    if candidate.as_ref() == normalized {
                        return true;
                    }
                }
            }
        }
        if *excluded_root_prefix && normalized.starts_with('/') {
            return true;
        }
        if !excluded_prefixes.is_empty() && excluded_prefix_mask.contains(first_after_slash) {
            for prefix in excluded_prefixes.iter() {
                if path_matches_segment_prefix(normalized, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Reports whether a response header name matches any configured sensitive header case-insensitively.
    ///
    /// # Arguments
    ///
    /// - `&str` - Outbound HTTP response header name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the header must be redacted or stripped.
    #[inline]
    pub(crate) fn is_sensitive_header(&self, name: &str) -> bool {
        let Self {
            sensitive_headers,
            sensitive_header_first_mask,
            sensitive_header_len_mask,
            ..
        } = self;
        let bytes: &[u8] = name.as_bytes();
        let len: usize = bytes.len();
        if len == 0 || (*sensitive_header_len_mask & length_mask_bit(len)) == 0 {
            return false;
        }
        if !sensitive_header_first_mask.contains(bytes[0].to_ascii_lowercase()) {
            return false;
        }
        for candidate in sensitive_headers.iter() {
            let cand_bytes: &[u8] = candidate.as_bytes();
            if cand_bytes.len() > len {
                break;
            }
            if cand_bytes.len() == len && bytes.eq_ignore_ascii_case(cand_bytes) {
                return true;
            }
        }
        false
    }

    /// Reports whether an extracted MIME media type qualifies for body scanning.
    ///
    /// # Arguments
    ///
    /// - `&str` - Extracted trimmed MIME media type (before `;`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when body scanning is allowed for this MIME type.
    #[inline]
    pub(crate) fn matches_media_type(&self, media_type: &str) -> bool {
        let Self {
            target_content_types,
            excluded_content_types,
            ..
        } = self;
        for excluded in excluded_content_types.iter() {
            if content_type_matches_rule(media_type, excluded.as_ref()) {
                return false;
            }
        }
        if target_content_types.is_empty() {
            return true;
        }
        for target in target_content_types.iter() {
            if content_type_matches_rule(media_type, target.as_ref()) {
                return true;
            }
        }
        false
    }
}

/// Implements [`Default`] for [`ResponseMaskConfig`].
impl Default for ResponseMaskConfig {
    /// Returns the default [`ResponseMaskPreset::FullCompliance`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default full-compliance configuration.
    fn default() -> Self {
        Self::from_preset(ResponseMaskPreset::FullCompliance)
    }
}

/// Inherent builder methods for [`ResponseMaskConfig`].
impl ResponseMaskConfig {
    /// Creates a new configuration initialized with the selected enterprise preset.
    ///
    /// # Arguments
    ///
    /// - `ResponseMaskPreset` - Enterprise compliance preset to apply.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`ResponseMaskConfig`] ready for optional customization.
    pub fn from_preset(preset: ResponseMaskPreset) -> Self {
        let default_json_fields: Vec<String> = DEFAULT_SENSITIVE_JSON_FIELDS
            .iter()
            .map(|field: &&str| (*field).to_owned())
            .collect();
        let default_headers: Vec<String> = DEFAULT_SENSITIVE_HEADERS
            .iter()
            .map(|header: &&str| (*header).to_owned())
            .collect();
        let default_targets: Vec<String> = DEFAULT_TARGET_CONTENT_TYPES
            .iter()
            .map(|mime: &&str| (*mime).to_owned())
            .collect();
        let default_excluded: Vec<String> = DEFAULT_EXCLUDED_CONTENT_TYPES
            .iter()
            .map(|mime: &&str| (*mime).to_owned())
            .collect();
        match preset {
            ResponseMaskPreset::PciDssStrict => Self {
                enabled: true,
                mask_credit_cards: true,
                preserve_pan_last4: true,
                mask_ssn: false,
                preserve_ssn_last4: false,
                mask_emails: false,
                mask_jwt: true,
                mask_json_fields: true,
                sensitive_json_fields: PCI_DSS_JSON_FIELDS
                    .iter()
                    .map(|field: &&str| (*field).to_owned())
                    .collect(),
                sensitive_headers: PCI_DSS_HEADERS
                    .iter()
                    .map(|header: &&str| (*header).to_owned())
                    .collect(),
                header_action: MaskHeaderAction::Redact,
                redaction_placeholder: DEFAULT_REDACTION_PLACEHOLDER.to_owned(),
                target_content_types: default_targets,
                excluded_content_types: default_excluded,
                skip_compressed_responses: true,
                max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                monitor_only: false,
                emit_redaction_header: true,
            },
            ResponseMaskPreset::GdprPii => Self {
                enabled: true,
                mask_credit_cards: true,
                preserve_pan_last4: true,
                mask_ssn: true,
                preserve_ssn_last4: true,
                mask_emails: true,
                mask_jwt: false,
                mask_json_fields: true,
                sensitive_json_fields: default_json_fields,
                sensitive_headers: GDPR_HEADERS
                    .iter()
                    .map(|header: &&str| (*header).to_owned())
                    .collect(),
                header_action: MaskHeaderAction::Redact,
                redaction_placeholder: DEFAULT_REDACTION_PLACEHOLDER.to_owned(),
                target_content_types: default_targets,
                excluded_content_types: default_excluded,
                skip_compressed_responses: true,
                max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                monitor_only: false,
                emit_redaction_header: false,
            },
            ResponseMaskPreset::ApiSecretGuard => Self {
                enabled: true,
                mask_credit_cards: false,
                preserve_pan_last4: true,
                mask_ssn: false,
                preserve_ssn_last4: true,
                mask_emails: false,
                mask_jwt: true,
                mask_json_fields: true,
                sensitive_json_fields: default_json_fields,
                sensitive_headers: API_SECRET_HEADERS
                    .iter()
                    .map(|header: &&str| (*header).to_owned())
                    .collect(),
                header_action: MaskHeaderAction::Strip,
                redaction_placeholder: DEFAULT_REDACTION_PLACEHOLDER.to_owned(),
                target_content_types: default_targets,
                excluded_content_types: default_excluded,
                skip_compressed_responses: true,
                max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                monitor_only: false,
                emit_redaction_header: true,
            },
            ResponseMaskPreset::FullCompliance => Self {
                enabled: true,
                mask_credit_cards: true,
                preserve_pan_last4: true,
                mask_ssn: true,
                preserve_ssn_last4: true,
                mask_emails: true,
                mask_jwt: true,
                mask_json_fields: true,
                sensitive_json_fields: default_json_fields,
                sensitive_headers: default_headers,
                header_action: MaskHeaderAction::Redact,
                redaction_placeholder: DEFAULT_REDACTION_PLACEHOLDER.to_owned(),
                target_content_types: default_targets,
                excluded_content_types: default_excluded,
                skip_compressed_responses: true,
                max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                monitor_only: false,
                emit_redaction_header: true,
            },
            ResponseMaskPreset::MonitorAudit => Self {
                enabled: true,
                mask_credit_cards: true,
                preserve_pan_last4: true,
                mask_ssn: true,
                preserve_ssn_last4: true,
                mask_emails: true,
                mask_jwt: true,
                mask_json_fields: true,
                sensitive_json_fields: default_json_fields,
                sensitive_headers: default_headers,
                header_action: MaskHeaderAction::Redact,
                redaction_placeholder: DEFAULT_REDACTION_PLACEHOLDER.to_owned(),
                target_content_types: default_targets,
                excluded_content_types: default_excluded,
                skip_compressed_responses: true,
                max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                monitor_only: true,
                emit_redaction_header: false,
            },
        }
    }

    /// Appends an exact path excluded from response masking.
    ///
    /// # Arguments
    ///
    /// - `P` - Path string implementing `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_excluded_path<P>(&mut self, path: P) -> &mut Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded path prefix excluded from response masking.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix implementing `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_excluded_prefix<P>(&mut self, prefix: P) -> &mut Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Appends a custom case-insensitive sensitive JSON field name to redact.
    ///
    /// # Arguments
    ///
    /// - `F` - Field name implementing `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_sensitive_json_field<F>(&mut self, field: F) -> &mut Self
    where
        F: Into<String>,
    {
        self.get_mut_sensitive_json_fields().push(field.into());
        self
    }

    /// Appends a custom case-insensitive sensitive response header name to redact or strip.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name implementing `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_sensitive_header<H>(&mut self, header: H) -> &mut Self
    where
        H: Into<String>,
    {
        self.get_mut_sensitive_headers().push(header.into());
        self
    }

    /// Appends an eligible MIME content-type prefix or `+suffix` rule for body scanning.
    ///
    /// # Arguments
    ///
    /// - `M` - MIME rule implementing `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_target_content_type<M>(&mut self, mime: M) -> &mut Self
    where
        M: Into<String>,
    {
        self.get_mut_target_content_types().push(mime.into());
        self
    }

    /// Appends an excluded MIME content-type prefix or `+suffix` rule skipped from body scanning.
    ///
    /// # Arguments
    ///
    /// - `M` - MIME rule implementing `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_excluded_content_type<M>(&mut self, mime: M) -> &mut Self
    where
        M: Into<String>,
    {
        self.get_mut_excluded_content_types().push(mime.into());
        self
    }

    /// Validates and compiles this configuration into an immutable [`ResponseMaskEngine`].
    ///
    /// # Returns
    ///
    /// - `Result<ResponseMaskEngine, ResponseMaskError>` - Compiled engine or validation error.
    pub fn build(&self) -> Result<ResponseMaskEngine, ResponseMaskError> {
        ResponseMaskEngine::new(self.clone())
    }
}

/// Implements [`fmt::Debug`] for [`ResponseMaskEngine`].
impl fmt::Debug for ResponseMaskEngine {
    /// Formats a concise diagnostic representation of [`ResponseMaskEngine`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        formatter
            .debug_struct(ENGINE_DEBUG_NAME)
            .field("enabled", &inner.enabled)
            .field("monitor_only", &inner.monitor_only)
            .field("max_scan_bytes", &inner.max_scan_bytes)
            .field("json_fields", &inner.json_fields.fields.len())
            .field("sensitive_headers", &inner.sensitive_headers.len())
            .finish()
    }
}

/// Inherent implementation of [`ResponseMaskEngine`].
impl ResponseMaskEngine {
    /// Validates and compiles a [`ResponseMaskConfig`] into an immutable lock-free engine.
    ///
    /// # Arguments
    ///
    /// - `ResponseMaskConfig` - Declarative response masking policy.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ResponseMaskError>` - Compiled engine or validation error.
    pub fn new(config: ResponseMaskConfig) -> Result<Self, ResponseMaskError> {
        let max_scan_bytes: usize = config.get_max_scan_bytes();
        if max_scan_bytes == 0 {
            return Err(ResponseMaskError::InvalidMaxScanBytes);
        }
        let redaction_placeholder: String =
            validate_replacement(config.get_redaction_placeholder())?;
        let mut normalized_json: Vec<String> =
            Vec::with_capacity(config.get_sensitive_json_fields().len());
        for raw in config.get_sensitive_json_fields() {
            normalized_json.push(normalize_json_field_name(raw)?);
        }
        let json_fields: JsonFieldMatcher = JsonFieldMatcher::compile(normalized_json);
        let mut normalized_headers: Vec<String> =
            Vec::with_capacity(config.get_sensitive_headers().len());
        for raw in config.get_sensitive_headers() {
            normalized_headers.push(normalize_header_name(raw)?);
        }
        normalized_headers.sort_unstable();
        normalized_headers.dedup();
        normalized_headers.sort_unstable_by(|a: &String, b: &String| {
            a.len().cmp(&b.len()).then_with(|| a.cmp(b))
        });
        let mut sensitive_header_first_mask: PrefixMask256 = PrefixMask256::default();
        let mut sensitive_header_len_mask: u64 = 0;
        let mut sensitive_headers_vec: Vec<Box<str>> = Vec::with_capacity(normalized_headers.len());
        for hdr in normalized_headers {
            let bytes: &[u8] = hdr.as_bytes();
            sensitive_header_first_mask.insert(bytes[0]);
            sensitive_header_len_mask |= length_mask_bit(bytes.len());
            sensitive_headers_vec.push(hdr.into_boxed_str());
        }
        let mut target_mimes: Vec<Box<str>> =
            Vec::with_capacity(config.get_target_content_types().len());
        for raw in config.get_target_content_types() {
            target_mimes.push(normalize_content_type_rule(raw)?.into_boxed_str());
        }
        let mut excluded_mimes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_content_types().len());
        for raw in config.get_excluded_content_types() {
            excluded_mimes.push(normalize_content_type_rule(raw)?.into_boxed_str());
        }
        let mut exact_paths: Vec<String> = Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_root_exact: bool = false;
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_path_rule(raw)?;
            if norm == "/" {
                excluded_root_exact = true;
            } else {
                exact_paths.push(norm);
            }
        }
        exact_paths.sort_unstable();
        exact_paths.dedup();
        let mut excluded_exact_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_exact_len_mask: u64 = 0;
        for path in &exact_paths {
            let pb: &[u8] = path.as_bytes();
            excluded_exact_mask.insert(pb[1]);
            excluded_exact_len_mask |= length_mask_bit(pb.len());
        }
        let (excluded_exact_small, excluded_exact_set): ExactPathPartition =
            if exact_paths.len() <= EXACT_LINEAR_THRESHOLD {
                let small: Vec<Box<str>> = exact_paths
                    .into_iter()
                    .map(String::into_boxed_str)
                    .collect();
                (small.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<Box<str>> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in exact_paths {
                    let _: bool = set.insert(item.into_boxed_str());
                }
                (Vec::new().into_boxed_slice(), Some(set))
            };
        let mut prefix_list: Vec<String> = Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_root_prefix: bool = false;
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_path_rule(raw)?;
            if norm == "/" {
                excluded_root_prefix = true;
            } else {
                prefix_list.push(norm);
            }
        }
        prefix_list.sort_unstable();
        prefix_list.dedup();
        prefix_list.sort_unstable_by(|a: &String, b: &String| {
            b.len().cmp(&a.len()).then_with(|| a.cmp(b))
        });
        let mut excluded_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_prefixes_vec: Vec<Box<str>> = Vec::with_capacity(prefix_list.len());
        for prefix in prefix_list {
            excluded_prefix_mask.insert(prefix.as_bytes()[1]);
            excluded_prefixes_vec.push(prefix.into_boxed_str());
        }
        let has_exclusions: bool = excluded_root_exact
            || !excluded_exact_small.is_empty()
            || excluded_exact_set.is_some()
            || excluded_root_prefix
            || !excluded_prefixes_vec.is_empty();
        let mask_credit_cards: bool = config.get_mask_credit_cards();
        let mask_ssn: bool = config.get_mask_ssn();
        let mask_emails: bool = config.get_mask_emails();
        let mask_jwt: bool = config.get_mask_jwt();
        let mask_json_fields: bool =
            config.get_mask_json_fields() && !json_fields.fields.is_empty();
        let mut trigger_flags: u8 = 0;
        if mask_credit_cards || mask_ssn {
            trigger_flags |= TRIGGER_DIGITS;
        }
        if mask_emails {
            trigger_flags |= TRIGGER_AT;
        }
        if mask_jwt {
            trigger_flags |= TRIGGER_JWT_E;
        }
        if mask_json_fields {
            trigger_flags |= TRIGGER_QUOTE;
        }
        let telemetry_stripes: Box<TelemetryStripeArray> =
            Box::new(from_fn(|_: usize| ResponseMaskTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ResponseMaskEngineInner {
                enabled: config.get_enabled(),
                mask_credit_cards,
                preserve_pan_last4: config.get_preserve_pan_last4(),
                mask_ssn,
                preserve_ssn_last4: config.get_preserve_ssn_last4(),
                trigger_flags,
                json_fields,
                sensitive_headers: sensitive_headers_vec.into_boxed_slice(),
                sensitive_header_first_mask,
                sensitive_header_len_mask,
                header_action: config.get_header_action(),
                redaction_placeholder: redaction_placeholder.into_boxed_str(),
                target_content_types: target_mimes.into_boxed_slice(),
                excluded_content_types: excluded_mimes.into_boxed_slice(),
                skip_compressed_responses: config.get_skip_compressed_responses(),
                max_scan_bytes,
                has_exclusions,
                excluded_root_exact,
                excluded_exact_mask,
                excluded_exact_len_mask,
                excluded_exact_small,
                excluded_exact_set,
                excluded_prefix_mask,
                excluded_root_prefix,
                excluded_prefixes: excluded_prefixes_vec.into_boxed_slice(),
                monitor_only: config.get_monitor_only(),
                emit_redaction_header: config.get_emit_redaction_header(),
                telemetry_stripes,
            }),
        })
    }

    /// Reports whether this engine is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when active.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled
    }

    /// Reports whether `monitor_only` audit mode is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when audit-only mode suppresses payload and header mutations.
    #[inline]
    pub fn is_monitor_only(&self) -> bool {
        let Self { inner } = self;
        inner.monitor_only
    }

    /// Runs the zero-future synchronous request-phase check, recording request telemetry and path exclusions.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    pub fn handle_request(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &ResponseMaskTelemetryStripe = inner.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            return Status::Continue;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.is_path_excluded(path) {
            let mut summary: ResponseMaskSummary = ResponseMaskSummary::default();
            summary
                .set_decision(ResponseMaskDecision::AllowExcludedPath)
                .set_monitor_only(inner.monitor_only);
            store_summary(ctx, summary);
        }
        Status::Continue
    }

    /// Runs the zero-future synchronous response-phase redaction pipeline over headers and body.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    pub fn handle_response(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &ResponseMaskTelemetryStripe = inner.stripe();
        stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
            let mut summary: ResponseMaskSummary = ResponseMaskSummary::default();
            summary.set_decision(ResponseMaskDecision::AllowDisabled);
            store_summary(ctx, summary);
            return Status::Continue;
        }
        let (is_bypassed, was_excluded): (bool, bool) = read_context_flags(ctx);
        if is_bypassed {
            stripe.allowed_bypassed.fetch_add(1, Ordering::Relaxed);
            let mut summary: ResponseMaskSummary = ResponseMaskSummary::default();
            summary
                .set_decision(ResponseMaskDecision::AllowBypassed)
                .set_monitor_only(inner.monitor_only)
                .set_bypassed(true);
            store_summary(ctx, summary);
            return Status::Continue;
        }
        let path_excluded: bool =
            was_excluded || inner.is_path_excluded(ctx.get_request().get_path().as_str());
        if path_excluded {
            stripe.allowed_excluded_path.fetch_add(1, Ordering::Relaxed);
            let mut summary: ResponseMaskSummary = ResponseMaskSummary::default();
            summary
                .set_decision(ResponseMaskDecision::AllowExcludedPath)
                .set_monitor_only(inner.monitor_only);
            store_summary(ctx, summary);
            return Status::Continue;
        }
        let mutate: bool = !inner.monitor_only;
        let (header_redactions, is_compressed, mime_eligible): (u32, bool, bool) =
            process_response_headers_single_pass(ctx.get_mut_response(), inner, mutate);
        if header_redactions > 0 {
            stripe
                .header_redactions
                .fetch_add(u64::from(header_redactions), Ordering::Relaxed);
        }
        let body_len: usize = ctx.get_response().get_body().len();
        let (body_counts, skip_decision, scanned_bytes): (
            BodyScanCounts,
            Option<ResponseMaskDecision>,
            u64,
        ) = if body_len == 0 {
            (
                BodyScanCounts::default(),
                Some(ResponseMaskDecision::AllowEmptyBody),
                0,
            )
        } else if is_compressed {
            (
                BodyScanCounts::default(),
                Some(ResponseMaskDecision::AllowCompressed),
                0,
            )
        } else if !mime_eligible {
            (
                BodyScanCounts::default(),
                Some(ResponseMaskDecision::AllowExcludedMime),
                0,
            )
        } else if body_len > inner.max_scan_bytes {
            (
                BodyScanCounts::default(),
                Some(ResponseMaskDecision::AllowExceedsMaxScan),
                0,
            )
        } else {
            let scanned: u64 = body_len as u64;
            stripe
                .total_scanned_bytes
                .fetch_add(scanned, Ordering::Relaxed);
            let (counts, masked_opt): (BodyScanCounts, Option<Vec<u8>>) =
                scan_and_mask_body(ctx.get_response().get_body().as_slice(), inner, mutate);
            if let Some(masked) = masked_opt {
                ctx.get_mut_response().set_body(masked);
            }
            (counts, None, scanned)
        };
        if body_counts.pan > 0 {
            stripe
                .pan_redactions
                .fetch_add(u64::from(body_counts.pan), Ordering::Relaxed);
        }
        if body_counts.ssn > 0 {
            stripe
                .ssn_redactions
                .fetch_add(u64::from(body_counts.ssn), Ordering::Relaxed);
        }
        if body_counts.email > 0 {
            stripe
                .email_redactions
                .fetch_add(u64::from(body_counts.email), Ordering::Relaxed);
        }
        if body_counts.jwt > 0 {
            stripe
                .jwt_redactions
                .fetch_add(u64::from(body_counts.jwt), Ordering::Relaxed);
        }
        if body_counts.json_field > 0 {
            stripe
                .json_field_redactions
                .fetch_add(u64::from(body_counts.json_field), Ordering::Relaxed);
        }
        let total_redactions: u32 = body_counts.total().saturating_add(header_redactions);
        let (decision, mutated): (ResponseMaskDecision, bool) = if total_redactions > 0 {
            if inner.monitor_only {
                stripe.monitor_only_findings.fetch_add(1, Ordering::Relaxed);
                (ResponseMaskDecision::MonitorWouldRedact, false)
            } else {
                stripe.responses_redacted.fetch_add(1, Ordering::Relaxed);
                if inner.emit_redaction_header {
                    let mut dec_buf: DecimalStackBuf =
                        [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
                    let count_str: &str = format_u32_decimal(total_redactions, &mut dec_buf);
                    set_response_header_in_place(
                        ctx.get_mut_response().get_mut_headers(),
                        RESPONSE_MASK_REDACTIONS_HEADER,
                        count_str,
                    );
                }
                (ResponseMaskDecision::Redacted, true)
            }
        } else {
            let clean_decision: ResponseMaskDecision =
                skip_decision.unwrap_or(ResponseMaskDecision::AllowCleanFastPath);
            match clean_decision {
                ResponseMaskDecision::AllowEmptyBody => {
                    stripe.allowed_empty_body.fetch_add(1, Ordering::Relaxed);
                }
                ResponseMaskDecision::AllowCompressed => {
                    stripe.allowed_compressed.fetch_add(1, Ordering::Relaxed);
                }
                ResponseMaskDecision::AllowExcludedMime => {
                    stripe.allowed_excluded_mime.fetch_add(1, Ordering::Relaxed);
                }
                ResponseMaskDecision::AllowExceedsMaxScan => {
                    stripe
                        .allowed_exceeds_max_scan
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    stripe
                        .allowed_clean_fast_path
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            (clean_decision, false)
        };
        let mut summary: ResponseMaskSummary = ResponseMaskSummary::default();
        summary
            .set_decision(decision)
            .set_total_redactions(total_redactions)
            .set_pan_redactions(body_counts.pan)
            .set_ssn_redactions(body_counts.ssn)
            .set_email_redactions(body_counts.email)
            .set_jwt_redactions(body_counts.jwt)
            .set_json_field_redactions(body_counts.json_field)
            .set_header_redactions(header_redactions)
            .set_scanned_bytes(scanned_bytes)
            .set_monitor_only(inner.monitor_only)
            .set_mutated(mutated)
            .set_bypassed(false);
        store_summary(ctx, summary);
        Status::Continue
    }

    /// Aggregates a point-in-time [`ResponseMaskStats`] snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `ResponseMaskStats` - Aggregated telemetry counters.
    pub fn stats(&self) -> ResponseMaskStats {
        let Self { inner } = self;
        let mut stats: ResponseMaskStats = ResponseMaskStats::default();
        for stripe in inner.telemetry_stripes.iter() {
            stats.total_requests = stats
                .total_requests
                .saturating_add(stripe.total_requests.load(Ordering::Relaxed));
            stats.total_responses = stats
                .total_responses
                .saturating_add(stripe.total_responses.load(Ordering::Relaxed));
            stats.allowed_disabled = stats
                .allowed_disabled
                .saturating_add(stripe.allowed_disabled.load(Ordering::Relaxed));
            stats.allowed_bypassed = stats
                .allowed_bypassed
                .saturating_add(stripe.allowed_bypassed.load(Ordering::Relaxed));
            stats.allowed_excluded_path = stats
                .allowed_excluded_path
                .saturating_add(stripe.allowed_excluded_path.load(Ordering::Relaxed));
            stats.allowed_excluded_mime = stats
                .allowed_excluded_mime
                .saturating_add(stripe.allowed_excluded_mime.load(Ordering::Relaxed));
            stats.allowed_compressed = stats
                .allowed_compressed
                .saturating_add(stripe.allowed_compressed.load(Ordering::Relaxed));
            stats.allowed_exceeds_max_scan = stats
                .allowed_exceeds_max_scan
                .saturating_add(stripe.allowed_exceeds_max_scan.load(Ordering::Relaxed));
            stats.allowed_empty_body = stats
                .allowed_empty_body
                .saturating_add(stripe.allowed_empty_body.load(Ordering::Relaxed));
            stats.allowed_clean_fast_path = stats
                .allowed_clean_fast_path
                .saturating_add(stripe.allowed_clean_fast_path.load(Ordering::Relaxed));
            stats.responses_redacted = stats
                .responses_redacted
                .saturating_add(stripe.responses_redacted.load(Ordering::Relaxed));
            stats.monitor_only_findings = stats
                .monitor_only_findings
                .saturating_add(stripe.monitor_only_findings.load(Ordering::Relaxed));
            stats.pan_redactions = stats
                .pan_redactions
                .saturating_add(stripe.pan_redactions.load(Ordering::Relaxed));
            stats.ssn_redactions = stats
                .ssn_redactions
                .saturating_add(stripe.ssn_redactions.load(Ordering::Relaxed));
            stats.email_redactions = stats
                .email_redactions
                .saturating_add(stripe.email_redactions.load(Ordering::Relaxed));
            stats.jwt_redactions = stats
                .jwt_redactions
                .saturating_add(stripe.jwt_redactions.load(Ordering::Relaxed));
            stats.json_field_redactions = stats
                .json_field_redactions
                .saturating_add(stripe.json_field_redactions.load(Ordering::Relaxed));
            stats.header_redactions = stats
                .header_redactions
                .saturating_add(stripe.header_redactions.load(Ordering::Relaxed));
            stats.total_scanned_bytes = stats
                .total_scanned_bytes
                .saturating_add(stripe.total_scanned_bytes.load(Ordering::Relaxed));
        }
        stats
    }

    /// Resets all 32 atomic telemetry stripes to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry_stripes.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.total_responses.store(0, Ordering::Relaxed);
            stripe.allowed_disabled.store(0, Ordering::Relaxed);
            stripe.allowed_bypassed.store(0, Ordering::Relaxed);
            stripe.allowed_excluded_path.store(0, Ordering::Relaxed);
            stripe.allowed_excluded_mime.store(0, Ordering::Relaxed);
            stripe.allowed_compressed.store(0, Ordering::Relaxed);
            stripe.allowed_exceeds_max_scan.store(0, Ordering::Relaxed);
            stripe.allowed_empty_body.store(0, Ordering::Relaxed);
            stripe.allowed_clean_fast_path.store(0, Ordering::Relaxed);
            stripe.responses_redacted.store(0, Ordering::Relaxed);
            stripe.monitor_only_findings.store(0, Ordering::Relaxed);
            stripe.pan_redactions.store(0, Ordering::Relaxed);
            stripe.ssn_redactions.store(0, Ordering::Relaxed);
            stripe.email_redactions.store(0, Ordering::Relaxed);
            stripe.jwt_redactions.store(0, Ordering::Relaxed);
            stripe.json_field_redactions.store(0, Ordering::Relaxed);
            stripe.header_redactions.store(0, Ordering::Relaxed);
            stripe.total_scanned_bytes.store(0, Ordering::Relaxed);
        }
    }
}

/// Inherent namespace methods for [`ResponseMaskPlugin`].
impl ResponseMaskPlugin {
    /// Compiles `config` and installs the process-wide [`ResponseMaskEngine`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `ResponseMaskConfig` - Declarative response masking configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ResponseMaskEngine, ResponseMaskError>` - Installed engine handle, or validation/re-init error.
    pub fn init(config: ResponseMaskConfig) -> Result<ResponseMaskEngine, ResponseMaskError> {
        let engine: ResponseMaskEngine = ResponseMaskEngine::new(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: ResponseMaskEngine| ResponseMaskError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`ResponseMaskEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ResponseMaskEngine>` - Global engine handle when initialized.
    #[inline]
    pub fn engine() -> Option<ResponseMaskEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reports whether [`ResponseMaskPlugin::init`] has installed the global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Marks the active request in `ctx` to bypass response masking for the current response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        let _: &mut Context = ctx.set_attribute(RESPONSE_MASK_BYPASS_ATTR, true);
    }

    /// Reports whether the active request in `ctx` was marked to bypass response masking.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when bypass was requested.
    #[inline]
    pub fn is_bypassed(ctx: &Context) -> bool {
        ctx.try_get_attribute_ref::<bool, &str>(RESPONSE_MASK_BYPASS_ATTR)
            .copied()
            .unwrap_or(false)
    }

    /// Returns a cloned [`ResponseMaskSummary`] from `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<ResponseMaskSummary>` - Cloned redaction summary, if present.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<ResponseMaskSummary> {
        Self::summary_ref(ctx).cloned()
    }

    /// Borrows the [`ResponseMaskSummary`] stored in `ctx` without cloning.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<&ResponseMaskSummary>` - Borrowed redaction summary, if present.
    #[inline]
    pub fn summary_ref(ctx: &Context) -> Option<&ResponseMaskSummary> {
        ctx.try_get_attribute_ref::<ResponseMaskSummary, &str>(RESPONSE_MASK_ATTR)
    }
}

/// Implements [`ServerHook`] for [`ResponseMaskRequestHook`] (`#[request_middleware(-161)]`).
impl ServerHook for ResponseMaskRequestHook {
    /// Zero-future synchronous request-phase fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let status: Status = match GLOBAL_ENGINE.get() {
            Some(engine) => engine.handle_request(ctx),
            None => Status::Continue,
        };
        Some(status)
    }

    /// Constructs the hook instance for async fallback execution.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed hook marker.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Executes the request-phase middleware check asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.handle_request(ctx),
            None => Status::Continue,
        }
    }
}

/// Implements [`ServerHook`] for [`ResponseMaskResponseHook`] (`#[response_middleware(-5)]`).
impl ServerHook for ResponseMaskResponseHook {
    /// Zero-future synchronous response-phase fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let status: Status = match GLOBAL_ENGINE.get() {
            Some(engine) => engine.handle_response(ctx),
            None => Status::Continue,
        };
        Some(status)
    }

    /// Constructs the hook instance for async fallback execution.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed hook marker.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Executes the response-phase redaction pipeline asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _stream: &mut Stream, ctx: &mut Context) -> Status {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.handle_response(ctx),
            None => Status::Continue,
        }
    }
}
