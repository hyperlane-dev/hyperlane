use super::*;

/// Implements [`Display`] for [`ValidationErrorKind`].
impl Display for ValidationErrorKind {
    /// Formats the failure kind as a canonical lowercase identifier.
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
            Self::Header => KIND_HEADER,
            Self::Query => KIND_QUERY,
            Self::Body => KIND_BODY,
            Self::JsonSyntax => KIND_JSON_SYNTAX,
        };
        f.write_str(label)
    }
}

/// Inherent builder methods for [`ParamRule`].
impl ParamRule {
    /// Creates a new optional parameter validation rule for `name`.
    ///
    /// # Arguments
    ///
    /// - `S` - Header or query parameter name.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized parameter rule.
    pub fn new<S>(name: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            required: false,
            min_len: None,
            max_len: None,
            ascii_only: false,
            int_min: None,
            int_max: None,
            float_min: None,
            float_max: None,
            allowed_values: HashSetXxHash3_64Factory::hash_set_xx_hash3_64(),
            prefix: None,
            suffix: None,
            format: None,
        }
    }

    /// Marks whether this parameter is required.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether absence rejects the request.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_required(mut self, required: bool) -> Self {
        self.set_required(required);
        self
    }

    /// Sets the inclusive minimum byte length.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum byte length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_min_len(mut self, min_len: usize) -> Self {
        self.set_min_len(Some(min_len));
        self
    }

    /// Sets the inclusive maximum byte length.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum byte length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_max_len(mut self, max_len: usize) -> Self {
        self.set_max_len(Some(max_len));
        self
    }

    /// Enforces ASCII-only byte values when `true`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether non-ASCII values are rejected.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_ascii_only(mut self, ascii_only: bool) -> Self {
        self.set_ascii_only(ascii_only);
        self
    }

    /// Sets inclusive signed 64-bit integer bounds.
    ///
    /// # Arguments
    ///
    /// - `i64` - Minimum integer value.
    /// - `i64` - Maximum integer value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_int_range(mut self, min: i64, max: i64) -> Self {
        self.set_int_min(Some(min));
        self.set_int_max(Some(max));
        self
    }

    /// Sets inclusive finite floating-point bounds.
    ///
    /// # Arguments
    ///
    /// - `f64` - Minimum finite value.
    /// - `f64` - Maximum finite value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_float_range(mut self, min: f64, max: f64) -> Self {
        self.set_float_min(Some(min));
        self.set_float_max(Some(max));
        self
    }

    /// Populates an `O(1)` allowlist of exact permitted values.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of permitted string values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_allowed_values<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for item in values {
            let _: bool = self.get_mut_allowed_values().insert(item.into());
        }
        self
    }

    /// Requires values to start with `prefix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Required prefix string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.set_prefix(Some(prefix.into()));
        self
    }

    /// Requires values to end with `suffix`.
    ///
    /// # Arguments
    ///
    /// - `S` - Required suffix string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_suffix<S>(mut self, suffix: S) -> Self
    where
        S: Into<String>,
    {
        self.set_suffix(Some(suffix.into()));
        self
    }

    /// Sets a branchless LUT format validator.
    ///
    /// # Arguments
    ///
    /// - `StringFormat` - Built-in format check.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated parameter rule.
    pub fn with_format(mut self, format: StringFormat) -> Self {
        self.set_format(Some(format));
        self
    }
}

/// Inherent builder methods for [`JsonPropertyRule`].
impl JsonPropertyRule {
    /// Creates a new optional JSON property rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Top-level JSON property key.
    /// - `JsonValueType` - Expected JSON value type.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized JSON property rule.
    pub fn new<S>(name: S, value_type: JsonValueType) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            value_type,
            required: false,
            min_len: None,
            max_len: None,
            min_num: None,
            max_num: None,
            format: None,
            allowed_values: HashSetXxHash3_64Factory::hash_set_xx_hash3_64(),
        }
    }

    /// Marks whether this property is required.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether absence rejects the JSON object.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated property rule.
    pub fn with_required(mut self, required: bool) -> Self {
        self.set_required(required);
        self
    }

    /// Sets the minimum byte length (for strings) or item count (for arrays).
    ///
    /// # Arguments
    ///
    /// - `usize` - Inclusive minimum length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated property rule.
    pub fn with_min_len(mut self, min_len: usize) -> Self {
        self.set_min_len(Some(min_len));
        self
    }

    /// Sets the maximum byte length (for strings) or item count (for arrays).
    ///
    /// # Arguments
    ///
    /// - `usize` - Inclusive maximum length.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated property rule.
    pub fn with_max_len(mut self, max_len: usize) -> Self {
        self.set_max_len(Some(max_len));
        self
    }

    /// Sets inclusive numeric range bounds.
    ///
    /// # Arguments
    ///
    /// - `f64` - Inclusive minimum value.
    /// - `f64` - Inclusive maximum value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated property rule.
    pub fn with_num_range(mut self, min: f64, max: f64) -> Self {
        self.set_min_num(Some(min));
        self.set_max_num(Some(max));
        self
    }

    /// Sets a branchless LUT format check for string properties.
    ///
    /// # Arguments
    ///
    /// - `StringFormat` - Built-in format validator.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated property rule.
    pub fn with_format(mut self, format: StringFormat) -> Self {
        self.set_format(Some(format));
        self
    }

    /// Populates an `O(1)` allowlist of permitted string values.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of permitted string values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated property rule.
    pub fn with_allowed_values<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for item in values {
            let _: bool = self.get_mut_allowed_values().insert(item.into());
        }
        self
    }
}

/// Default JSON body schema expecting a JSON object with DoS bounds.
impl Default for JsonBodySchema {
    /// Builds a default object schema (`max_depth = 32`, `max_body_bytes = 1 MiB`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default JSON body schema.
    fn default() -> Self {
        Self::object()
    }
}

/// Inherent builder methods for [`JsonBodySchema`].
impl JsonBodySchema {
    /// Creates a JSON body schema expecting a root JSON object.
    ///
    /// # Returns
    ///
    /// - `Self` - Object root JSON schema.
    pub fn object() -> Self {
        Self {
            root_type: JsonValueType::Object,
            required_body: true,
            max_depth: DEFAULT_JSON_MAX_DEPTH,
            max_body_bytes: DEFAULT_JSON_MAX_BODY_BYTES,
            min_items: None,
            max_items: None,
            additional_properties: true,
            properties: Vec::new(),
        }
    }

    /// Creates a JSON body schema expecting a root JSON array.
    ///
    /// # Returns
    ///
    /// - `Self` - Array root JSON schema.
    pub fn array() -> Self {
        Self {
            root_type: JsonValueType::Array,
            required_body: true,
            max_depth: DEFAULT_JSON_MAX_DEPTH,
            max_body_bytes: DEFAULT_JSON_MAX_BODY_BYTES,
            min_items: None,
            max_items: None,
            additional_properties: true,
            properties: Vec::new(),
        }
    }

    /// Controls whether an empty body is rejected.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the body is mandatory.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_required_body(mut self, required: bool) -> Self {
        self.set_required_body(required);
        self
    }

    /// Sets the maximum nesting depth guard (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum nesting depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.set_max_depth(max_depth.max(1));
        self
    }

    /// Sets the maximum JSON payload byte size.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum payload size in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.set_max_body_bytes(max_body_bytes);
        self
    }

    /// Sets the inclusive minimum root array length.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum item count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_min_items(mut self, min_items: usize) -> Self {
        self.set_min_items(Some(min_items));
        self
    }

    /// Sets the inclusive maximum root array length.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum item count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_max_items(mut self, max_items: usize) -> Self {
        self.set_max_items(Some(max_items));
        self
    }

    /// Controls whether undeclared object properties are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `false` rejects unknown top-level keys.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_additional_properties(mut self, allowed: bool) -> Self {
        self.set_additional_properties(allowed);
        self
    }

    /// Appends one top-level object property schema rule.
    ///
    /// # Arguments
    ///
    /// - `JsonPropertyRule` - Property rule to enforce.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated JSON body schema.
    pub fn with_property(mut self, rule: JsonPropertyRule) -> Self {
        self.get_mut_properties().push(rule);
        self
    }
}

/// Inherent builder methods for [`RouteSchema`].
impl RouteSchema {
    /// Creates a validation schema targeting an exact route path.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact route path.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized exact route schema.
    pub fn exact<S>(path: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: false,
            methods: Vec::new(),
            headers: Vec::new(),
            query_params: Vec::new(),
            json_body: None,
        }
    }

    /// Creates a validation schema targeting a segment-bounded route prefix.
    ///
    /// # Arguments
    ///
    /// - `S` - Route prefix path.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized prefix route schema.
    pub fn prefix<S>(path: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            path: path.into(),
            is_prefix: true,
            methods: Vec::new(),
            headers: Vec::new(),
            query_params: Vec::new(),
            json_body: None,
        }
    }

    /// Restricts this schema to specific HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `Vec<Method>` - Guarded HTTP methods (empty matches all).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route schema.
    pub fn with_methods(mut self, methods: Vec<Method>) -> Self {
        self.set_methods(methods);
        self
    }

    /// Appends a header validation rule.
    ///
    /// # Arguments
    ///
    /// - `ParamRule` - Header constraint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route schema.
    pub fn with_header(mut self, rule: ParamRule) -> Self {
        self.get_mut_headers().push(rule);
        self
    }

    /// Appends a query parameter validation rule.
    ///
    /// # Arguments
    ///
    /// - `ParamRule` - Query parameter constraint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route schema.
    pub fn with_query(mut self, rule: ParamRule) -> Self {
        self.get_mut_query_params().push(rule);
        self
    }

    /// Attaches a streaming zero-DOM JSON body schema.
    ///
    /// # Arguments
    ///
    /// - `JsonBodySchema` - JSON body schema to enforce.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route schema.
    pub fn with_json_body(mut self, schema: JsonBodySchema) -> Self {
        self.set_json_body(Some(schema));
        self
    }
}

/// Default configuration for [`ValidationConfig`].
impl Default for ValidationConfig {
    /// Builds an empty validation configuration with RFC 9457 defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            routes: Vec::new(),
            bypass_paths: HashSetXxHash3_64Factory::hash_set_xx_hash3_64(),
            semantic_status_code: DEFAULT_SEMANTIC_STATUS_CODE,
            problem_type_uri: DEFAULT_PROBLEM_TYPE_URI.to_owned(),
        }
    }
}

/// Inherent builder methods for [`ValidationConfig`].
impl ValidationConfig {
    /// Appends a route validation schema.
    ///
    /// # Arguments
    ///
    /// - `RouteSchema` - Compiled route schema to register.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_route(mut self, route: RouteSchema) -> Self {
        self.get_mut_routes().push(route);
        self
    }

    /// Registers an exact request path that bypasses validation completely.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact bypass path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bypass_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        let _: bool = self.get_mut_bypass_paths().insert(path.into());
        self
    }

    /// Sets the HTTP status code emitted for semantic body validation failures.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code (typically `400` or `422`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_semantic_status_code(mut self, status_code: usize) -> Self {
        self.set_semantic_status_code(status_code);
        self
    }

    /// Sets the RFC 9457 `type` URI emitted in Problem Details JSON responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Problem type URI.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_problem_type_uri<S>(mut self, uri: S) -> Self
    where
        S: Into<String>,
    {
        self.set_problem_type_uri(uri.into());
        self
    }
}

/// Inherent telemetry helpers for [`ValidationMetrics`].
impl ValidationMetrics {
    /// Creates a zero-initialized 32-stripe cache-line-isolated telemetry table.
    ///
    /// # Returns
    ///
    /// - `Self` - New telemetry store.
    pub(crate) fn new() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| ValidationMetricStripe::default())),
        }
    }

    /// Returns the calling thread's dedicated cache-line-aligned stripe.
    ///
    /// # Returns
    ///
    /// - `&ValidationMetricStripe` - Thread-local stripe reference.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &ValidationMetricStripe {
        let Self { stripes } = self;
        &stripes[current_validation_stripe()]
    }

    /// Sums all 32 stripes into a point-in-time [`ValidationStatsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `ValidationStatsSnapshot` - Aggregated telemetry counts.
    pub(crate) fn snapshot(&self) -> ValidationStatsSnapshot {
        let Self { stripes } = self;
        let mut snap: ValidationStatsSnapshot = ValidationStatsSnapshot::default();
        for s in stripes.iter() {
            snap.validated_ok += s.validated_ok.load(Ordering::Relaxed);
            snap.rejected_header += s.rejected_header.load(Ordering::Relaxed);
            snap.rejected_query += s.rejected_query.load(Ordering::Relaxed);
            snap.rejected_body += s.rejected_body.load(Ordering::Relaxed);
            snap.rejected_json_syntax += s.rejected_json_syntax.load(Ordering::Relaxed);
            snap.bypassed += s.bypassed.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Streaming zero-DOM RFC 8259 byte scanner methods.
impl<'a> JsonScanner<'a> {
    /// Creates a new streaming JSON scanner over `bytes` with nesting limit `max_depth`.
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - Raw JSON payload bytes.
    /// - `usize` - Maximum permitted nesting depth.
    ///
    /// # Returns
    ///
    /// - `Self` - Scanner positioned at byte `0`.
    #[inline(always)]
    pub(crate) fn new(bytes: &'a [u8], max_depth: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
            max_depth: max_depth.max(1),
        }
    }

    /// Returns a syntax failure descriptor for the body.
    ///
    /// # Arguments
    ///
    /// - `&str` - Syntax error message.
    ///
    /// # Returns
    ///
    /// - `ValidationFailure` - `400 Bad Request` JSON syntax failure.
    #[inline(always)]
    fn syntax_err(msg: &str) -> ValidationFailure {
        make_failure(
            ValidationErrorKind::JsonSyntax,
            FIELD_BODY,
            msg,
            HttpStatus::BadRequest.code(),
        )
    }

    /// Advances past RFC 8259 JSON insignificant whitespace (` `, `\t`, `\r`, `\n`).
    #[inline(always)]
    pub(crate) fn skip_ws(&mut self) {
        let Self { bytes, pos, .. } = self;
        if *pos < bytes.len() && bytes[*pos] > b' ' {
            return;
        }
        while *pos < bytes.len() {
            let b: u8 = bytes[*pos];
            if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                *pos += 1;
            } else {
                break;
            }
        }
    }

    /// Peeks the current byte without advancing.
    ///
    /// # Returns
    ///
    /// - `Option<u8>` - Next unread byte or `None` at EOF.
    #[inline(always)]
    pub(crate) fn peek(&self) -> Option<u8> {
        let Self { bytes, pos, .. } = self;
        bytes.get(*pos).copied()
    }

    /// Parses 4 hexadecimal digits starting at `self.pos` and advances by 4 bytes.
    ///
    /// # Returns
    ///
    /// - `Result<u32, ValidationFailure>` - Decoded 16-bit code unit or syntax error.
    fn read_hex4(&mut self) -> Result<u32, ValidationFailure> {
        let Self { bytes, pos, .. } = self;
        if *pos + 4 > bytes.len() {
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        }
        let mut acc: u32 = 0;
        for idx in 0..4usize {
            let v: u8 = HEX_LUT[bytes[*pos + idx] as usize];
            if v == 0xFF {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            }
            acc = (acc << 4) | u32::from(v);
        }
        *pos += 4;
        Ok(acc)
    }

    /// Parses a JSON string literal, borrowing directly from `bytes` when unescaped or decoding into `scratch`.
    ///
    /// # Arguments
    ///
    /// - `&mut String` - Reusable scratch buffer used only when escape sequences are present.
    ///
    /// # Returns
    ///
    /// - `Result<(&'a str, bool), ValidationFailure>` - `(raw_slice_if_unescaped, used_scratch)` or syntax error.
    pub(crate) fn read_string(
        &mut self,
        scratch: &mut String,
    ) -> Result<(&'a str, bool), ValidationFailure> {
        let Self { bytes, pos, .. } = self;
        if bytes.get(*pos).copied() != Some(b'"') {
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        }
        *pos += 1;
        let start: usize = *pos;
        let (stop, is_ascii): (usize, bool) = scan_json_string_plain_simd(bytes, start);
        if stop >= bytes.len() {
            *pos = bytes.len();
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        }
        let b: u8 = bytes[stop];
        if b == BYTE_QUOTE {
            let raw: &'a [u8] = &bytes[start..stop];
            *pos = stop + 1;
            let s: &'a str = if is_ascii {
                // SAFETY: `scan_json_string_plain_simd` proved every byte in `raw` is `< 0x80` (valid UTF-8).
                unsafe { from_utf8_unchecked(raw) }
            } else {
                from_utf8(raw).map_err(|_| Self::syntax_err(MSG_INVALID_JSON))?
            };
            return Ok((s, false));
        }
        if b < BYTE_SPACE {
            *pos = stop;
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        }
        *pos = stop;
        scratch.clear();
        let prefix: &str =
            from_utf8(&bytes[start..*pos]).map_err(|_| Self::syntax_err(MSG_INVALID_JSON))?;
        scratch.push_str(prefix);
        loop {
            let Some(b) = self.peek() else {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            };
            if b == b'"' {
                self.advance(1);
                return Ok(("", true));
            }
            if b < 0x20 {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            }
            if b == b'\\' {
                self.advance(1);
                let Some(esc) = self.peek() else {
                    return Err(Self::syntax_err(MSG_INVALID_JSON));
                };
                self.advance(1);
                match esc {
                    b'"' => scratch.push('"'),
                    b'\\' => scratch.push('\\'),
                    b'/' => scratch.push('/'),
                    b'b' => scratch.push('\u{0008}'),
                    b'f' => scratch.push('\u{000c}'),
                    b'n' => scratch.push('\n'),
                    b'r' => scratch.push('\r'),
                    b't' => scratch.push('\t'),
                    b'u' => {
                        let code: u32 = self.read_hex4()?;
                        let ch: char = from_u32(code).unwrap_or('\u{FFFD}');
                        scratch.push(ch);
                    }
                    _ => return Err(Self::syntax_err(MSG_INVALID_JSON)),
                }
            } else {
                self.read_unescaped_segment(scratch)?;
            }
        }
    }

    /// Advances the scanner cursor by `n` bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Byte delta.
    #[inline(always)]
    fn advance(&mut self, n: usize) {
        let Self { pos, .. } = self;
        *pos += n;
    }

    /// Enters one nested JSON container level while enforcing `max_depth`.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when within `max_depth`.
    #[inline(always)]
    fn enter_container(&mut self) -> Result<(), ValidationFailure> {
        let Self {
            pos,
            depth,
            max_depth,
            ..
        } = self;
        if *depth >= *max_depth {
            return Err(Self::syntax_err(MSG_JSON_MAX_DEPTH));
        }
        *depth += 1;
        *pos += 1;
        Ok(())
    }

    /// Exits one nested JSON container level and consumes the closing delimiter.
    #[inline(always)]
    fn exit_container(&mut self) {
        let Self { pos, depth, .. } = self;
        *pos += 1;
        *depth -= 1;
    }

    /// Appends a contiguous unescaped string run to `scratch`.
    ///
    /// # Arguments
    ///
    /// - `&mut String` - Destination string buffer.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` on valid UTF-8.
    fn read_unescaped_segment(&mut self, scratch: &mut String) -> Result<(), ValidationFailure> {
        let Self { bytes, pos, .. } = self;
        let seg_start: usize = *pos;
        let (stop, is_ascii): (usize, bool) = scan_json_string_plain_simd(bytes, seg_start);
        *pos = stop;
        let seg: &str = if is_ascii {
            // SAFETY: `scan_json_string_plain_simd` proved every byte in `bytes[seg_start..stop]` is `< 0x80`.
            unsafe { from_utf8_unchecked(&bytes[seg_start..stop]) }
        } else {
            from_utf8(&bytes[seg_start..stop]).map_err(|_| Self::syntax_err(MSG_INVALID_JSON))?
        };
        scratch.push_str(seg);
        Ok(())
    }

    /// Scans a JSON number per RFC 8259 §6 and reports its raw slice and whether it is an integer.
    ///
    /// # Returns
    ///
    /// - `Result<(&'a str, bool), ValidationFailure>` - `(raw_number_text, is_integer)` or syntax error.
    pub(crate) fn read_number(&mut self) -> Result<(&'a str, bool), ValidationFailure> {
        let Self { bytes, pos, .. } = self;
        let start: usize = *pos;
        if bytes.get(*pos).copied() == Some(b'-') {
            *pos += 1;
        }
        let Some(&first) = bytes.get(*pos) else {
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        };
        if first == b'0' {
            *pos += 1;
            if bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            }
        } else if first.is_ascii_digit() {
            *pos += 1;
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
        } else {
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        }
        let mut is_integer: bool = true;
        if bytes.get(*pos).copied() == Some(b'.') {
            is_integer = false;
            *pos += 1;
            if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            }
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
        }
        if matches!(bytes.get(*pos).copied(), Some(b'e' | b'E')) {
            is_integer = false;
            *pos += 1;
            if matches!(bytes.get(*pos).copied(), Some(b'+' | b'-')) {
                *pos += 1;
            }
            if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            }
            while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                *pos += 1;
            }
        }
        // SAFETY: Every byte in `bytes[start..*pos]` was verified to be an ASCII digit, sign, dot, or `e`/`E`.
        let text: &'a str = unsafe { from_utf8_unchecked(&bytes[start..*pos]) };
        Ok((text, is_integer))
    }

    /// Consumes a literal byte keyword (`true`, `false`, `null`).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Expected ASCII literal bytes.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when matched.
    #[inline(always)]
    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ValidationFailure> {
        let Self { bytes, pos, .. } = self;
        if bytes.get(*pos..*pos + lit.len()) == Some(lit) {
            *pos += lit.len();
            Ok(())
        } else {
            Err(Self::syntax_err(MSG_INVALID_JSON))
        }
    }

    /// Skips any valid JSON value recursively while enforcing `max_depth`.
    ///
    /// # Arguments
    ///
    /// - `&mut String` - Reusable string escape scratch buffer.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when syntax and depth are valid.
    pub(crate) fn skip_value(&mut self, scratch: &mut String) -> Result<(), ValidationFailure> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        };
        match b {
            b'"' => {
                let _: (&str, bool) = self.read_string(scratch)?;
                Ok(())
            }
            b'{' => self.skip_object(scratch),
            b'[' => {
                let _: usize = self.scan_array_count(scratch)?;
                Ok(())
            }
            b't' => self.expect_literal(JSON_LIT_TRUE),
            b'f' => self.expect_literal(JSON_LIT_FALSE),
            b'n' => self.expect_literal(JSON_LIT_NULL),
            _ => {
                let _: (&str, bool) = self.read_number()?;
                Ok(())
            }
        }
    }

    /// Scans a JSON array and returns its element count while enforcing `max_depth`.
    ///
    /// # Arguments
    ///
    /// - `&mut String` - Reusable string escape scratch buffer.
    ///
    /// # Returns
    ///
    /// - `Result<usize, ValidationFailure>` - Element count or syntax/depth failure.
    pub(crate) fn scan_array_count(
        &mut self,
        scratch: &mut String,
    ) -> Result<usize, ValidationFailure> {
        self.enter_container()?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.exit_container();
            return Ok(0);
        }
        let mut count: usize = 0;
        loop {
            self.skip_value(scratch)?;
            count += 1;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.advance(1);
                }
                Some(b']') => {
                    self.exit_container();
                    return Ok(count);
                }
                _ => return Err(Self::syntax_err(MSG_INVALID_JSON)),
            }
        }
    }

    /// Scans a JSON object without DOM allocation while enforcing `max_depth`.
    ///
    /// # Arguments
    ///
    /// - `&mut String` - Reusable string escape scratch buffer.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when syntax and depth are valid.
    pub(crate) fn skip_object(&mut self, scratch: &mut String) -> Result<(), ValidationFailure> {
        self.enter_container()?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.exit_container();
            return Ok(());
        }
        loop {
            self.skip_ws();
            let _: (&str, bool) = self.read_string(scratch)?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(Self::syntax_err(MSG_INVALID_JSON));
            }
            self.advance(1);
            self.skip_value(scratch)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.advance(1);
                }
                Some(b'}') => {
                    self.exit_container();
                    return Ok(());
                }
                _ => return Err(Self::syntax_err(MSG_INVALID_JSON)),
            }
        }
    }

    /// Validates one top-level object property value directly against `rule`.
    ///
    /// # Arguments
    ///
    /// - `&JsonPropertyRule` - Schema rule for this property.
    /// - `usize` - HTTP status code emitted for semantic schema violations.
    /// - `&mut String` - Reusable scratch buffer for escaped strings.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when valid.
    pub(crate) fn validate_property_value(
        &mut self,
        rule: &JsonPropertyRule,
        semantic_status: usize,
        scratch: &mut String,
    ) -> Result<(), ValidationFailure> {
        self.skip_ws();
        let Some(first) = self.peek() else {
            return Err(Self::syntax_err(MSG_INVALID_JSON));
        };
        let prop_name: &str = rule.get_name();
        match rule.get_value_type() {
            JsonValueType::Any => self.skip_value(scratch),
            JsonValueType::String => {
                if first != b'"' {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ));
                }
                let (raw, used_scratch): (&str, bool) = self.read_string(scratch)?;
                let val: &str = if used_scratch { scratch.as_str() } else { raw };
                if let Some(min_len) = rule.get_min_len()
                    && val.len() < min_len
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_TOO_SHORT,
                        semantic_status,
                    ));
                }
                if let Some(max_len) = rule.get_max_len()
                    && val.len() > max_len
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_TOO_LONG,
                        semantic_status,
                    ));
                }
                if !rule.get_allowed_values().is_empty() && !rule.get_allowed_values().contains(val)
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_NOT_ALLOWED,
                        semantic_status,
                    ));
                }
                if let Some(fmt_rule) = rule.get_format()
                    && !matches_string_format(fmt_rule, val)
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_FORMAT_MISMATCH,
                        semantic_status,
                    ));
                }
                Ok(())
            }
            JsonValueType::Integer | JsonValueType::Number => {
                if first != b'-' && !first.is_ascii_digit() {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ));
                }
                let (raw_num, is_int): (&str, bool) = self.read_number()?;
                if rule.get_value_type() == JsonValueType::Integer && !is_int {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ));
                }
                if rule.get_min_num().is_some() || rule.get_max_num().is_some() {
                    let num_val: f64 =
                        if is_int && let Some(fast_int) = parse_json_i64_fast(raw_num) {
                            fast_int as f64
                        } else {
                            raw_num
                                .parse::<f64>()
                                .ok()
                                .filter(|v: &f64| v.is_finite())
                                .ok_or_else(|| {
                                    make_failure(
                                        ValidationErrorKind::Body,
                                        prop_name,
                                        MSG_INVALID_FLOAT,
                                        semantic_status,
                                    )
                                })?
                        };
                    if let Some(min_v) = rule.get_min_num()
                        && num_val < min_v
                    {
                        return Err(make_failure(
                            ValidationErrorKind::Body,
                            prop_name,
                            MSG_FLOAT_TOO_SMALL,
                            semantic_status,
                        ));
                    }
                    if let Some(max_v) = rule.get_max_num()
                        && num_val > max_v
                    {
                        return Err(make_failure(
                            ValidationErrorKind::Body,
                            prop_name,
                            MSG_FLOAT_TOO_LARGE,
                            semantic_status,
                        ));
                    }
                }
                Ok(())
            }
            JsonValueType::Boolean => {
                if first == b't' {
                    self.expect_literal(JSON_LIT_TRUE)
                } else if first == b'f' {
                    self.expect_literal(JSON_LIT_FALSE)
                } else {
                    Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ))
                }
            }
            JsonValueType::Array => {
                if first != b'[' {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ));
                }
                let item_count: usize = self.scan_array_count(scratch)?;
                if let Some(min_len) = rule.get_min_len()
                    && item_count < min_len
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_ARRAY_TOO_SHORT,
                        semantic_status,
                    ));
                }
                if let Some(max_len) = rule.get_max_len()
                    && item_count > max_len
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_ARRAY_TOO_LONG,
                        semantic_status,
                    ));
                }
                Ok(())
            }
            JsonValueType::Object => {
                if first != b'{' {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ));
                }
                self.skip_object(scratch)
            }
            JsonValueType::Null => {
                if first != b'n' {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        prop_name,
                        MSG_JSON_PROP_TYPE,
                        semantic_status,
                    ));
                }
                self.expect_literal(JSON_LIT_NULL)
            }
        }
    }
}

/// Inherent compilation and zero-DOM validation methods for [`CompiledJsonBodySchema`].
impl CompiledJsonBodySchema {
    /// Compiles a [`JsonBodySchema`] into an `O(1)` property table and required bitmask.
    ///
    /// # Arguments
    ///
    /// - `JsonBodySchema` - User-configured JSON body schema.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-DOM body schema.
    pub(crate) fn compile(schema: JsonBodySchema) -> Self {
        let mut prop_index: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        prop_index.reserve(schema.get_properties().len());
        let mut required_mask: u64 = 0;
        let mut required_overflow: Vec<usize> = Vec::new();
        let mut prop_first_mask: [u64; 4] = [0u64; 4];
        let mut prop_min_len: usize = usize::MAX;
        let mut prop_max_len: usize = 0;
        for (idx, prop) in schema.get_properties().iter().enumerate() {
            let name_bytes: &[u8] = prop.get_name().as_bytes();
            let nlen: usize = name_bytes.len();
            if nlen < prop_min_len {
                prop_min_len = nlen;
            }
            if nlen > prop_max_len {
                prop_max_len = nlen;
            }
            if let Some(&b0) = name_bytes.first() {
                mask256_set(&mut prop_first_mask, b0);
            }
            let _: Option<usize> = prop_index.insert(prop.get_name().clone(), idx);
            if prop.get_required() {
                if idx < 64 {
                    required_mask |= 1u64 << idx;
                } else {
                    required_overflow.push(idx);
                }
            }
        }
        let prop_small: Box<[(Box<str>, usize)]> =
            if schema.get_properties().len() <= SMALL_JSON_PROP_LIMIT {
                schema
                    .get_properties()
                    .iter()
                    .enumerate()
                    .map(|(idx, prop): (usize, &JsonPropertyRule)| {
                        (prop.get_name().as_str().into(), idx)
                    })
                    .collect::<Vec<(Box<str>, usize)>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        Self {
            schema,
            prop_index,
            prop_small,
            prop_first_mask,
            prop_min_len,
            prop_max_len,
            required_mask,
            required_overflow,
        }
    }

    /// Resolves property index for `key_str` using prefilter + linear scan on small schemas before hashing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Parsed JSON object property name.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Index inside `schema.properties`, if declared.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn lookup_property(&self, key_str: &str) -> Option<usize> {
        let Self {
            prop_index,
            prop_small,
            prop_first_mask,
            prop_min_len,
            prop_max_len,
            ..
        } = self;
        let kb: &[u8] = key_str.as_bytes();
        let klen: usize = kb.len();
        if klen < *prop_min_len || klen > *prop_max_len {
            return None;
        }
        if let Some(&b0) = kb.first()
            && !mask256_has(prop_first_mask, b0)
        {
            return None;
        }
        if !prop_small.is_empty() {
            for (name, idx) in prop_small.iter() {
                if name.len() == klen && name.as_bytes() == kb {
                    return Some(*idx);
                }
            }
            return None;
        }
        prop_index.get(key_str).copied()
    }

    /// Validates raw HTTP request body bytes in a single zero-DOM pass.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP request body bytes.
    /// - `usize` - HTTP status code emitted on semantic schema failures.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when valid.
    pub(crate) fn validate_body(
        &self,
        body: &[u8],
        semantic_status: usize,
    ) -> Result<(), ValidationFailure> {
        let Self {
            schema,
            required_mask,
            required_overflow,
            ..
        } = self;
        if body.is_empty() {
            if schema.get_required_body() {
                return Err(make_failure(
                    ValidationErrorKind::Body,
                    FIELD_BODY,
                    MSG_BODY_REQUIRED,
                    semantic_status,
                ));
            }
            return Ok(());
        }
        if body.len() > schema.get_max_body_bytes() {
            return Err(make_failure(
                ValidationErrorKind::Body,
                FIELD_BODY,
                MSG_BODY_TOO_LARGE,
                semantic_status,
            ));
        }
        let mut scanner: JsonScanner<'_> = JsonScanner::new(body, schema.get_max_depth());
        let mut key_scratch: String = String::new();
        let mut val_scratch: String = String::new();
        scanner.skip_ws();
        let Some(first) = scanner.peek() else {
            return Err(JsonScanner::syntax_err(MSG_INVALID_JSON));
        };
        match schema.get_root_type() {
            JsonValueType::Object => {
                if first != b'{' {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        FIELD_BODY,
                        MSG_JSON_ROOT_TYPE,
                        semantic_status,
                    ));
                }
                scanner.depth += 1;
                scanner.pos += 1;
                scanner.skip_ws();
                let mut seen_mask: u64 = 0;
                let mut seen_overflow: Vec<bool> = vec![false; required_overflow.len()];
                if scanner.peek() == Some(b'}') {
                    scanner.pos += 1;
                    scanner.depth -= 1;
                } else {
                    loop {
                        scanner.skip_ws();
                        let (raw_key, used_scratch): (&str, bool) =
                            scanner.read_string(&mut key_scratch)?;
                        let key_str: &str = if used_scratch {
                            key_scratch.as_str()
                        } else {
                            raw_key
                        };
                        scanner.skip_ws();
                        if scanner.peek() != Some(b':') {
                            return Err(JsonScanner::syntax_err(MSG_INVALID_JSON));
                        }
                        scanner.pos += 1;
                        if let Some(prop_idx) = self.lookup_property(key_str) {
                            if prop_idx < 64 {
                                seen_mask |= 1u64 << prop_idx;
                            } else if let Some(ov_pos) = required_overflow
                                .iter()
                                .position(|idx: &usize| *idx == prop_idx)
                            {
                                seen_overflow[ov_pos] = true;
                            }
                            let rule: &JsonPropertyRule = &schema.get_properties()[prop_idx];
                            scanner.validate_property_value(
                                rule,
                                semantic_status,
                                &mut val_scratch,
                            )?;
                        } else if !schema.get_additional_properties() {
                            return Err(make_failure(
                                ValidationErrorKind::Body,
                                key_str,
                                MSG_JSON_ADDITIONAL_PROP,
                                semantic_status,
                            ));
                        } else {
                            scanner.skip_value(&mut val_scratch)?;
                        }
                        scanner.skip_ws();
                        match scanner.peek() {
                            Some(b',') => {
                                scanner.pos += 1;
                            }
                            Some(b'}') => {
                                scanner.pos += 1;
                                scanner.depth -= 1;
                                break;
                            }
                            _ => return Err(JsonScanner::syntax_err(MSG_INVALID_JSON)),
                        }
                    }
                }
                let missing_bits: u64 = *required_mask & !seen_mask;
                if missing_bits != 0 {
                    let missing_idx: usize = missing_bits.trailing_zeros() as usize;
                    let missing_name: &str = schema.get_properties()[missing_idx].get_name();
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        missing_name,
                        MSG_JSON_PROP_REQUIRED,
                        semantic_status,
                    ));
                }
                for (ov_pos, &prop_idx) in required_overflow.iter().enumerate() {
                    if !seen_overflow[ov_pos] {
                        let missing_name: &str = schema.get_properties()[prop_idx].get_name();
                        return Err(make_failure(
                            ValidationErrorKind::Body,
                            missing_name,
                            MSG_JSON_PROP_REQUIRED,
                            semantic_status,
                        ));
                    }
                }
            }
            JsonValueType::Array => {
                if first != b'[' {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        FIELD_BODY,
                        MSG_JSON_ROOT_TYPE,
                        semantic_status,
                    ));
                }
                let item_count: usize = scanner.scan_array_count(&mut val_scratch)?;
                if let Some(min_items) = schema.get_min_items()
                    && item_count < min_items
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        FIELD_BODY,
                        MSG_JSON_ARRAY_TOO_SHORT,
                        semantic_status,
                    ));
                }
                if let Some(max_items) = schema.get_max_items()
                    && item_count > max_items
                {
                    return Err(make_failure(
                        ValidationErrorKind::Body,
                        FIELD_BODY,
                        MSG_JSON_ARRAY_TOO_LONG,
                        semantic_status,
                    ));
                }
            }
            _ => {
                scanner.skip_value(&mut val_scratch)?;
            }
        }
        scanner.skip_ws();
        if scanner.pos != scanner.bytes.len() {
            return Err(JsonScanner::syntax_err(MSG_INVALID_JSON));
        }
        Ok(())
    }
}

/// Inherent compilation and matching methods for [`CompiledRouteSchema`].
impl CompiledRouteSchema {
    /// Compiles a [`RouteSchema`] into pre-lowercased header keys, method bitmask, and indexed JSON schema.
    ///
    /// # Arguments
    ///
    /// - `RouteSchema` - User-configured route schema.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled route schema.
    pub(crate) fn compile(route: RouteSchema) -> Self {
        let RouteSchema {
            path,
            methods,
            headers,
            query_params,
            json_body,
            ..
        } = route;
        let normalized_path: String = normalize_route_path(&path);
        let mut method_mask: u16 = 0;
        let mut custom_methods: Vec<Method> = Vec::new();
        for method in methods {
            let bit: u16 = method_bit(&method);
            if bit != 0 {
                method_mask |= bit;
            } else {
                custom_methods.push(method);
            }
        }
        let headers: Vec<CompiledParamRule> = headers
            .into_iter()
            .map(|r: ParamRule| CompiledParamRule {
                lookup_key: r.get_name().trim().to_ascii_lowercase(),
                rule: r,
            })
            .collect();
        let query_params: Vec<CompiledParamRule> = query_params
            .into_iter()
            .map(|r: ParamRule| CompiledParamRule {
                lookup_key: r.get_name().clone(),
                rule: r,
            })
            .collect();
        let json_body: Option<CompiledJsonBodySchema> =
            json_body.map(CompiledJsonBodySchema::compile);
        Self {
            path: normalized_path,
            method_mask,
            custom_methods,
            headers,
            query_params,
            json_body,
        }
    }

    /// Reports whether this compiled schema applies to HTTP `method`.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming request HTTP method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when this schema matches `method`.
    #[inline(always)]
    pub(crate) fn matches_method(&self, method: &Method) -> bool {
        let Self {
            method_mask,
            custom_methods,
            ..
        } = self;
        if *method_mask == 0 && custom_methods.is_empty() {
            return true;
        }
        let bit: u16 = method_bit(method);
        if bit != 0 {
            (*method_mask & bit) != 0
        } else {
            custom_methods.iter().any(|m: &Method| m == method)
        }
    }

    /// Evaluates all header, query, and JSON body rules against `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `usize` - HTTP status code emitted on semantic JSON body failures.
    ///
    /// # Returns
    ///
    /// - `Result<(), ValidationFailure>` - `Ok(())` when all rules pass.
    pub(crate) fn validate(
        &self,
        request: &Request,
        semantic_status: usize,
    ) -> Result<(), ValidationFailure> {
        let Self {
            headers,
            query_params,
            json_body,
            ..
        } = self;
        let bad_req: usize = HttpStatus::BadRequest.code();
        if !headers.is_empty() {
            let req_headers: &RequestHeaders = request.get_headers();
            for compiled in headers {
                let value_opt: Option<&str> =
                    find_req_header_front(req_headers, &compiled.lookup_key);
                match value_opt {
                    Some(val) => {
                        validate_param_value(&compiled.rule, ValidationErrorKind::Header, val)?;
                    }
                    None if compiled.rule.get_required() => {
                        return Err(make_failure(
                            ValidationErrorKind::Header,
                            compiled.rule.get_name(),
                            MSG_HEADER_REQUIRED,
                            bad_req,
                        ));
                    }
                    None => {}
                }
            }
        }
        if !query_params.is_empty() {
            let req_querys: &RequestQuerys = request.get_querys();
            for compiled in query_params {
                let value_opt: Option<&str> =
                    find_req_query_front(req_querys, &compiled.lookup_key);
                match value_opt {
                    Some(val) => {
                        validate_param_value(&compiled.rule, ValidationErrorKind::Query, val)?;
                    }
                    None if compiled.rule.get_required() => {
                        return Err(make_failure(
                            ValidationErrorKind::Query,
                            compiled.rule.get_name(),
                            MSG_QUERY_REQUIRED,
                            bad_req,
                        ));
                    }
                    None => {}
                }
            }
        }
        if let Some(body_schema) = json_body {
            body_schema.validate_body(request.get_body(), semantic_status)?;
        }
        Ok(())
    }
}

/// Inherent internals for [`ValidationPluginInner`].
impl ValidationPluginInner {
    /// Checks whether `path` matches any configured bypass path using 256-bit prefiltering.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is bypassed.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_bypassed_path(&self, path: &str) -> bool {
        let Self {
            bypass_paths,
            bypass_small,
            bypass_mask,
            bypass_has_root,
            bypass_min_len,
            bypass_max_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen < *bypass_min_len || plen > *bypass_max_len {
            return false;
        }
        if !*bypass_has_root && !mask256_has(bypass_mask, pb[1]) {
            return false;
        }
        if !bypass_small.is_empty() {
            for item in bypass_small.iter() {
                if item.len() == plen && item.as_bytes() == pb {
                    return true;
                }
            }
            return false;
        }
        bypass_paths.contains(path)
    }

    /// Finds the first matching compiled route schema for `(path, method)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&Method` - Incoming HTTP method.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRouteSchema>` - Matching compiled schema, or `None`.
    #[inline]
    pub(crate) fn match_route(&self, path: &str, method: &Method) -> Option<&CompiledRouteSchema> {
        let Self {
            exact_routes,
            exact_small,
            exact_mask,
            exact_has_root,
            exact_min_len,
            exact_max_len,
            prefix_routes,
            prefix_mask,
            prefix_has_root,
            prefix_min_len,
            ..
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen >= *exact_min_len
            && plen <= *exact_max_len
            && (*exact_has_root || mask256_has(exact_mask, pb[1]))
        {
            if !exact_small.is_empty() {
                for (route_path, candidates) in exact_small.iter() {
                    if route_path.len() == plen && route_path.as_bytes() == pb {
                        for schema in candidates {
                            if schema.matches_method(method) {
                                return Some(schema);
                            }
                        }
                        break;
                    }
                }
            } else if let Some(candidates) = exact_routes.get(path) {
                for schema in candidates {
                    if schema.matches_method(method) {
                        return Some(schema);
                    }
                }
            }
        }
        if !prefix_routes.is_empty()
            && plen >= *prefix_min_len
            && (*prefix_has_root || mask256_has(prefix_mask, pb[1]))
        {
            return prefix_routes.iter().find(|schema: &&CompiledRouteSchema| {
                prefix_matches(path, &schema.path) && schema.matches_method(method)
            });
        }
        None
    }

    /// Emits an RFC 9457 `application/problem+json` response onto `stream` safely for H1/H2/H3/HEAD.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    /// - `&ValidationFailure` - Validation failure details.
    pub(crate) async fn send_problem_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        failure: &ValidationFailure,
    ) {
        let Self { config, .. } = self;
        if ctx.get_request().get_version().is_http1_1()
            && !ctx.get_request().get_method().is_head()
            && ctx.get_response().get_headers().is_empty()
        {
            send_problem_h11_wire(stream, config.get_problem_type_uri(), failure).await;
            return;
        }
        let payload: Vec<u8> = build_problem_json(config.get_problem_type_uri(), failure);
        ctx.get_mut_response()
            .set_status_code(failure.get_status_code())
            .set_header(CONTENT_TYPE, PROBLEM_JSON_CONTENT_TYPE)
            .set_body(payload);
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
    }
}

/// Inherent API for [`ValidationPlugin`].
impl ValidationPlugin {
    /// Compiles a standalone [`ValidationPlugin`] instance from `config`.
    ///
    /// # Arguments
    ///
    /// - `ValidationConfig` - Route and JSON schema validation configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled validation plugin.
    pub fn new(config: ValidationConfig) -> Self {
        let mut exact_routes: HashMapXxHash3_64<String, Vec<CompiledRouteSchema>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_routes: Vec<CompiledRouteSchema> = Vec::new();
        for route in config.get_routes().iter().cloned() {
            let is_prefix: bool = route.get_is_prefix();
            let compiled: CompiledRouteSchema = CompiledRouteSchema::compile(route);
            if is_prefix {
                prefix_routes.push(compiled);
            } else {
                exact_routes
                    .entry(compiled.path.clone())
                    .or_default()
                    .push(compiled);
            }
        }
        prefix_routes.sort_by(|a: &CompiledRouteSchema, b: &CompiledRouteSchema| {
            b.path.len().cmp(&a.path.len())
        });
        let mut bypass_paths: HashSetXxHash3_64<String> =
            HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for path in config.get_bypass_paths() {
            let _: bool = bypass_paths.insert(normalize_route_path(path));
        }
        let mut bypass_mask: [u64; 4] = [0u64; 4];
        let mut bypass_has_root: bool = false;
        let mut bypass_min_len: usize = usize::MAX;
        let mut bypass_max_len: usize = 0;
        for path in bypass_paths.iter() {
            let pb: &[u8] = path.as_bytes();
            let plen: usize = pb.len();
            if plen < bypass_min_len {
                bypass_min_len = plen;
            }
            if plen > bypass_max_len {
                bypass_max_len = plen;
            }
            if plen <= 1 {
                bypass_has_root = true;
            } else {
                mask256_set(&mut bypass_mask, pb[1]);
            }
        }
        let bypass_small: Box<[Box<str>]> = if bypass_paths.len() <= SMALL_BYPASS_LINEAR_LIMIT {
            bypass_paths
                .drain()
                .map(String::into_boxed_str)
                .collect::<Vec<Box<str>>>()
                .into_boxed_slice()
        } else {
            Box::new([])
        };
        let mut exact_mask: [u64; 4] = [0u64; 4];
        let mut exact_has_root: bool = false;
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_max_len: usize = 0;
        for path in exact_routes.keys() {
            let pb: &[u8] = path.as_bytes();
            let plen: usize = pb.len();
            if plen < exact_min_len {
                exact_min_len = plen;
            }
            if plen > exact_max_len {
                exact_max_len = plen;
            }
            if plen <= 1 {
                exact_has_root = true;
            } else {
                mask256_set(&mut exact_mask, pb[1]);
            }
        }
        let mut exact_small: Box<[(Box<str>, Vec<CompiledRouteSchema>)]> = Box::new([]);
        if exact_routes.len() <= SMALL_ROUTE_LINEAR_LIMIT {
            exact_small = exact_routes
                .drain()
                .map(|(k, v): (String, Vec<CompiledRouteSchema>)| (k.into_boxed_str(), v))
                .collect::<Vec<(Box<str>, Vec<CompiledRouteSchema>)>>()
                .into_boxed_slice();
        }
        let mut prefix_mask: [u64; 4] = [0u64; 4];
        let mut prefix_has_root: bool = false;
        let mut prefix_min_len: usize = usize::MAX;
        for schema in prefix_routes.iter() {
            let pb: &[u8] = schema.path.as_bytes();
            let plen: usize = pb.len();
            if plen < prefix_min_len {
                prefix_min_len = plen;
            }
            if plen <= 1 {
                prefix_has_root = true;
            } else {
                mask256_set(&mut prefix_mask, pb[1]);
            }
        }
        Self {
            inner: Arc::new(ValidationPluginInner {
                config,
                exact_routes,
                exact_small,
                exact_mask,
                exact_has_root,
                exact_min_len,
                exact_max_len,
                prefix_routes,
                prefix_mask,
                prefix_has_root,
                prefix_min_len,
                bypass_paths,
                bypass_small,
                bypass_mask,
                bypass_has_root,
                bypass_min_len,
                bypass_max_len,
                metrics: ValidationMetrics::new(),
            }),
        }
    }

    /// Initializes the global [`ValidationPlugin`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `ValidationConfig` - Validation configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: ValidationConfig) -> &'static Self {
        VALIDATION_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`ValidationPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Global plugin reference, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        VALIDATION_PLUGIN.get()
    }

    /// Validates an incoming [`Request`] against compiled route schemas without mutating it.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request to validate.
    ///
    /// # Returns
    ///
    /// - `Result<bool, ValidationFailure>` - `Ok(true)` when validated, `Ok(false)` when bypassed/unmatched, or `Err(ValidationFailure)`.
    #[inline]
    pub fn validate_request(&self, request: &Request) -> Result<bool, ValidationFailure> {
        let Self { inner } = self;
        let stripe: &ValidationMetricStripe = inner.metrics.stripe();
        let path: &str = request.get_path().as_str();
        if inner.is_bypassed_path(path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        let Some(schema) = inner.match_route(path, request.get_method()) else {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        match schema.validate(request, inner.config.get_semantic_status_code()) {
            Ok(()) => {
                stripe.validated_ok.fetch_add(1, Ordering::Relaxed);
                Ok(true)
            }
            Err(failure) => {
                match failure.get_kind() {
                    ValidationErrorKind::Header => {
                        stripe.rejected_header.fetch_add(1, Ordering::Relaxed);
                    }
                    ValidationErrorKind::Query => {
                        stripe.rejected_query.fetch_add(1, Ordering::Relaxed);
                    }
                    ValidationErrorKind::Body => {
                        stripe.rejected_body.fetch_add(1, Ordering::Relaxed);
                    }
                    ValidationErrorKind::JsonSyntax => {
                        stripe.rejected_json_syntax.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(failure)
            }
        }
    }

    /// Captures a point-in-time snapshot of all validation telemetry counters.
    ///
    /// # Returns
    ///
    /// - `ValidationStatsSnapshot` - Aggregated counts across all 32 stripes.
    #[inline]
    pub fn stats(&self) -> ValidationStatsSnapshot {
        let Self { inner } = self;
        inner.metrics.snapshot()
    }

    /// Evaluates validation synchronously for a request context, stashing any failure for async emission.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when valid or bypassed; `false` when a failure was stashed.
    #[inline(always)]
    pub(crate) fn try_validate_context_sync(&self, ctx: &mut Context) -> bool {
        match self.validate_request(ctx.get_request()) {
            Ok(_) => true,
            Err(failure) => {
                stash_validation_failure(ctx, failure);
                false
            }
        }
    }

    /// Emits a structured RFC 9457 rejection response onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    /// - `&ValidationFailure` - Validation failure descriptor.
    pub(crate) async fn send_problem_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        failure: &ValidationFailure,
    ) {
        let Self { inner } = self;
        inner.send_problem_response(stream, ctx, failure).await;
    }
}

/// Implements [`ServerHook`] for [`ValidationHook`].
impl ServerHook for ValidationHook {
    /// Constructs a per-request [`ValidationHook`].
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

    /// Evaluates validation synchronously with zero future allocation on valid or bypassed traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when valid/bypassed/uninitialized; `None` when rejecting.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = ValidationPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.try_validate_context_sync(ctx) {
            Some(Status::Continue)
        } else {
            None
        }
    }

    /// Emits an RFC 9457 `application/problem+json` response when validation fails.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when valid/bypassed, `Status::Reject` when rejected.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = ValidationPlugin::get() else {
            return Status::Continue;
        };
        if let Some(failure) = take_validation_failure(ctx) {
            plugin.send_problem_response(stream, ctx, &failure).await;
            return Status::Reject;
        }
        match plugin.validate_request(ctx.get_request()) {
            Ok(_) => Status::Continue,
            Err(failure) => {
                plugin.send_problem_response(stream, ctx, &failure).await;
                Status::Reject
            }
        }
    }
}
