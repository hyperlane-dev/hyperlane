use super::*;

/// Implements [`Display`] for [`BaggageError`].
impl Display for BaggageError {
    /// Formats a human-readable diagnostic for W3C Baggage validation and lifecycle errors.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let message: &str = match self {
            Self::InvalidKey => ERR_INVALID_KEY,
            Self::InvalidValue => ERR_INVALID_VALUE,
            Self::InvalidPropertyKey => ERR_INVALID_PROPERTY_KEY,
            Self::InvalidPropertyValue => ERR_INVALID_PROPERTY_VALUE,
            Self::InvalidHeaderName => ERR_INVALID_HEADER_NAME,
            Self::InvalidLimit => ERR_INVALID_LIMIT,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
            Self::MalformedHeader => ERR_MALFORMED_HEADER,
            Self::LimitsExceeded => ERR_LIMITS_EXCEEDED,
        };
        formatter.write_str(message)
    }
}

/// Implements [`Error`] for [`BaggageError`].
impl Error for BaggageError {}

/// Inherent constructors for [`BaggageProperty`].
impl BaggageProperty {
    /// Creates a key-value baggage property (`;key=value`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Property token key.
    /// - `impl Into<String>` - Property value string.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed property.
    #[must_use]
    pub fn with_value(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: Some(value.into()),
        }
    }

    /// Creates a valueless flag baggage property (`;key`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Property token key.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed flag property.
    #[must_use]
    pub fn flag(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: None,
        }
    }
}

/// Inherent constructors and builders for [`BaggageEntry`].
impl BaggageEntry {
    /// Creates a baggage entry with `key` and `value` and no attached properties.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Baggage member key.
    /// - `impl Into<String>` - Baggage member value.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed entry.
    #[must_use]
    pub fn pair(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            properties: Vec::new(),
        }
    }

    /// Appends a metadata [`BaggageProperty`] to this entry and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `BaggageProperty` - Property to attach.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated entry.
    #[must_use]
    pub fn with_property(mut self, property: BaggageProperty) -> Self {
        self.get_mut_properties().push(property);
        self
    }
}

/// Inherent query and reset methods for [`BaggageContext`].
impl BaggageContext {
    /// Resets per-request fields in place while retaining the `entries` vector capacity for keep-alive reuse.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn reset_in_place(&mut self) {
        self.get_mut_entries().clear();
        self.set_raw_bytes(0);
        self.set_truncated(false);
        self.set_sanitized(false);
    }

    /// Looks up the string value for `key` without cloning.
    ///
    /// # Arguments
    ///
    /// - `&str` - Baggage member key.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Borrowed member value when present.
    #[must_use]
    pub fn get_value(&self, key: &str) -> Option<&str> {
        self.get_entries()
            .iter()
            .find(|entry: &&BaggageEntry| entry.get_key().as_str() == key)
            .map(|entry: &BaggageEntry| entry.get_value().as_str())
    }

    /// Looks up the full [`BaggageEntry`] for `key` without cloning.
    ///
    /// # Arguments
    ///
    /// - `&str` - Baggage member key.
    ///
    /// # Returns
    ///
    /// - `Option<&BaggageEntry>` - Borrowed member entry when present.
    #[must_use]
    pub fn get_entry(&self, key: &str) -> Option<&BaggageEntry> {
        self.get_entries()
            .iter()
            .find(|entry: &&BaggageEntry| entry.get_key().as_str() == key)
    }

    /// Serializes all active entries into a canonical W3C `baggage` header value.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Serialized header value, or `None` when no entries are present.
    #[must_use]
    pub fn to_header_value(&self) -> Option<String> {
        let entries: &Vec<BaggageEntry> = self.get_entries();
        if entries.is_empty() {
            return None;
        }
        Some(serialize_baggage_entries(entries))
    }
}

/// Implements [`Default`] for [`BaggageConfig`].
impl Default for BaggageConfig {
    /// Builds the default W3C Baggage configuration (`Sanitize`, 180 members, 8192 bytes).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: BaggageMode::Sanitize,
            max_members: DEFAULT_MAX_MEMBERS,
            max_bytes: DEFAULT_MAX_BYTES,
            max_key_len: DEFAULT_MAX_KEY_LEN,
            max_value_len: DEFAULT_MAX_VALUE_LEN,
            allowlist: Vec::new(),
            denylist: Vec::new(),
            strip_properties: false,
            default_entries: Vec::new(),
            echo_response_header: false,
            response_header_name: BAGGAGE_HEADER_NAME.to_owned(),
            preserve_existing_response_header: false,
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }
}

/// Inherent preset and fluent builder methods for [`BaggageConfig`].
impl BaggageConfig {
    /// Builds a [`BaggageConfig`] from an operational [`BaggagePreset`].
    ///
    /// # Arguments
    ///
    /// - `BaggagePreset` - Preset profile to apply.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`BaggageConfig`].
    #[must_use]
    pub fn preset(preset: BaggagePreset) -> Self {
        let mut config: Self = Self::default();
        match preset {
            BaggagePreset::Standard => {}
            BaggagePreset::StrictEnforce => {
                config.set_mode(BaggageMode::Enforce);
                config.set_max_members(PRESET_STRICT_MAX_MEMBERS);
                config.set_max_bytes(PRESET_STRICT_MAX_BYTES);
            }
            BaggagePreset::ObservabilityEcho => {
                config.set_echo_response_header(true);
            }
            BaggagePreset::MinimalAllowlist => {
                config.set_strip_properties(true);
                config.set_max_members(PRESET_MINIMAL_MAX_MEMBERS);
                config.set_max_bytes(PRESET_MINIMAL_MAX_BYTES);
            }
        }
        config
    }

    /// Sets the enforcement [`BaggageMode`] and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `BaggageMode` - Enforcement policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_mode(mut self, mode: BaggageMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets `max_members` and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum retained members per request.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_members(mut self, max_members: usize) -> Self {
        self.set_max_members(max_members);
        self
    }

    /// Sets `max_bytes` and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum total incoming header bytes per request.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_bytes(max_bytes);
        self
    }

    /// Sets `max_key_len` and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum byte length for any key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_key_len(mut self, max_key_len: usize) -> Self {
        self.set_max_key_len(max_key_len);
        self
    }

    /// Sets `max_value_len` and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum byte length for any value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_value_len(mut self, max_value_len: usize) -> Self {
        self.set_max_value_len(max_value_len);
        self
    }

    /// Adds a key to the allowlist and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Allowed baggage key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_key(mut self, key: impl Into<String>) -> Self {
        self.get_mut_allowlist().push(key.into());
        self
    }

    /// Adds a key to the denylist and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Denied baggage key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_deny_key(mut self, key: impl Into<String>) -> Self {
        self.get_mut_denylist().push(key.into());
        self
    }

    /// Sets `strip_properties` and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to drop `;prop=val` metadata from incoming entries.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_strip_properties(mut self, strip: bool) -> Self {
        self.set_strip_properties(strip);
        self
    }

    /// Appends a static default [`BaggageEntry`] applied when absent on ingress.
    ///
    /// # Arguments
    ///
    /// - `BaggageEntry` - Static default entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_entry(mut self, entry: BaggageEntry) -> Self {
        self.get_mut_default_entries().push(entry);
        self
    }

    /// Enables or disables response header echoing and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether [`BaggageResponseHook`] emits the baggage header on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_echo_response_header(mut self, echo: bool) -> Self {
        self.set_echo_response_header(echo);
        self
    }

    /// Sets the emitted response header name and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - HTTP header name token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_response_header_name(mut self, name: impl Into<String>) -> Self {
        self.set_response_header_name(name.into());
        self
    }

    /// Sets whether an already-present response header is preserved and returns `self`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Preserve flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_preserve_existing_response_header(mut self, preserve: bool) -> Self {
        self.set_preserve_existing_response_header(preserve);
        self
    }

    /// Sets the custom plain-text body emitted on `400 Bad Request` enforcement rejections.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Rejection body text.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_body(mut self, body: impl Into<String>) -> Self {
        self.set_reject_body(body.into());
        self
    }

    /// Validates this configuration and compiles it into an immutable [`BaggageEngine`].
    ///
    /// # Returns
    ///
    /// - `Result<BaggageEngine, BaggageError>` - Compiled engine or validation error.
    pub fn build(self) -> Result<BaggageEngine, BaggageError> {
        BaggageEngine::from_config(self)
    }
}

/// Inherent stack serializer methods for [`StackBaggageBuf`].
impl StackBaggageBuf {
    /// Creates an empty 512-byte uninitialized stack serializer buffer.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty serializer buffer.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; STACK_SERIALIZE_CAP],
            len: 0,
            overflow: None,
        }
    }

    /// Spills accumulated stack bytes into a heap [`String`] with room for `additional` bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Extra capacity needed beyond current length.
    ///
    /// # Returns
    ///
    /// - `&mut String` - Mutable reference to the heap spill buffer.
    #[cold]
    fn spill(&mut self, additional: usize) -> &mut String {
        let Self { buf, len, overflow } = self;
        let current_len: usize = *len;
        let mut spilled: String = String::with_capacity(current_len + additional);
        // SAFETY: `buf[..current_len]` contains valid ASCII/UTF-8 bytes written via `push_byte`/`push_str`.
        let initialized: &[u8] =
            unsafe { slice::from_raw_parts(buf.as_ptr().cast::<u8>(), current_len) };
        // SAFETY: Every byte pushed into `buf` originates from validated ASCII `&str` or ASCII delimiters.
        let text: &str = unsafe { from_utf8_unchecked(initialized) };
        spilled.push_str(text);
        overflow.insert(spilled)
    }

    /// Appends one ASCII delimiter byte into the stack buffer, spilling only past 512 bytes.
    ///
    /// # Arguments
    ///
    /// - `u8` - ASCII delimiter byte (`b','`, `b'='`, or `b';'`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn push_byte(&mut self, byte: u8) {
        let Self { buf, len, overflow } = self;
        if let Some(spilled) = overflow.as_mut() {
            spilled.push(byte as char);
            return;
        }
        let pos: usize = *len;
        if pos < STACK_SERIALIZE_CAP {
            buf[pos].write(byte);
            *len = pos + 1;
        } else {
            self.spill(1).push(byte as char);
        }
    }

    /// Appends a UTF-8 string slice into the stack buffer, spilling only past 512 bytes.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated ASCII/UTF-8 text slice.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn push_str(&mut self, text: &str) {
        let bytes: &[u8] = text.as_bytes();
        let Self { buf, len, overflow } = self;
        if let Some(spilled) = overflow.as_mut() {
            spilled.push_str(text);
            return;
        }
        let pos: usize = *len;
        let add: usize = bytes.len();
        if pos + add <= STACK_SERIALIZE_CAP {
            // SAFETY: `pos + add <= STACK_SERIALIZE_CAP`, so destination range is valid and non-overlapping.
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    buf.as_mut_ptr().cast::<u8>().add(pos),
                    add,
                );
            }
            *len = pos + add;
        } else {
            self.spill(add).push_str(text);
        }
    }

    /// Borrows the serialized W3C Baggage header bytes as a `&str` without allocating.
    ///
    /// # Returns
    ///
    /// - `&str` - Borrowed serialized header string.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn as_str(&self) -> &str {
        let Self { buf, len, overflow } = self;
        if let Some(spilled) = overflow.as_deref() {
            return spilled;
        }
        // SAFETY: Exactly `0..*len` bytes of `buf` were initialized with valid UTF-8/ASCII.
        let bytes: &[u8] = unsafe { slice::from_raw_parts(buf.as_ptr().cast::<u8>(), *len) };
        // SAFETY: Every byte written to `buf` came from `&str` or ASCII delimiters.
        unsafe { from_utf8_unchecked(bytes) }
    }

    /// Finalizes the serialized W3C Baggage header into an owned [`String`].
    ///
    /// # Returns
    ///
    /// - `String` - Serialized header string.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn into_string(self) -> String {
        let Self { buf, len, overflow } = self;
        if let Some(spilled) = overflow {
            return spilled;
        }
        // SAFETY: Exactly `0..len` bytes of `buf` were initialized with valid UTF-8/ASCII.
        let bytes: &[u8] = unsafe { slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
        // SAFETY: Every byte written to `buf` came from `&str` or ASCII delimiters.
        unsafe { from_utf8_unchecked(bytes) }.to_owned()
    }
}

/// Implements [`Debug`] for [`BaggageEngine`].
impl Debug for BaggageEngine {
    /// Formats a concise summary of the compiled baggage engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        formatter
            .debug_struct(ENGINE_DEBUG_NAME)
            .field(ENGINE_DEBUG_MODE_FIELD, &inner.mode)
            .field(ENGINE_DEBUG_MAX_MEMBERS_FIELD, &inner.max_members)
            .field(ENGINE_DEBUG_MAX_BYTES_FIELD, &inner.max_bytes)
            .field(ENGINE_DEBUG_ECHO_FIELD, &inner.echo_response_header)
            .finish()
    }
}

/// Inherent compilation, ingress parsing, response echoing, and telemetry methods for [`BaggageEngine`].
impl BaggageEngine {
    /// Compiles and validates a [`BaggageConfig`] into an immutable zero-allocation [`BaggageEngine`].
    ///
    /// # Arguments
    ///
    /// - `BaggageConfig` - Declarative baggage configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, BaggageError>` - Compiled engine or validation error.
    pub fn from_config(config: BaggageConfig) -> Result<Self, BaggageError> {
        let max_members: usize = config.get_max_members();
        let max_bytes: usize = config.get_max_bytes();
        let max_key_len: usize = config.get_max_key_len();
        let max_value_len: usize = config.get_max_value_len();
        if max_members == 0 || max_bytes == 0 || max_key_len == 0 || max_value_len == 0 {
            return Err(BaggageError::InvalidLimit);
        }
        let header_name: String = config.get_response_header_name().to_ascii_lowercase();
        if header_name.len() > MAX_HEADER_NAME_LEN
            || !is_valid_baggage_token(header_name.as_bytes())
        {
            return Err(BaggageError::InvalidHeaderName);
        }
        for key in config.get_allowlist() {
            if key.len() > max_key_len || !is_valid_baggage_token(key.as_bytes()) {
                return Err(BaggageError::InvalidKey);
            }
        }
        for key in config.get_denylist() {
            if key.len() > max_key_len || !is_valid_baggage_token(key.as_bytes()) {
                return Err(BaggageError::InvalidKey);
            }
        }
        let mut defaults: Vec<BaggageEntry> =
            Vec::with_capacity(config.get_default_entries().len());
        for entry in config.get_default_entries() {
            validate_baggage_entry(entry, max_key_len, max_value_len)?;
            let _: bool = upsert_baggage_entry(&mut defaults, entry.clone());
        }
        let frozen_default_header: Option<String> = if defaults.is_empty() {
            None
        } else {
            Some(serialize_baggage_entries(&defaults))
        };
        let reject_body: String = config.get_reject_body().clone();
        let (prebuilt_reject_wire, prebuilt_reject_head_wire): (Box<[u8]>, Box<[u8]>) =
            build_reject_wires(reject_body.as_str());
        let allowlist: Box<[String]> = config.get_allowlist().clone().into_boxed_slice();
        let (allow_len_mask, allow_has_long): (u64, bool) = build_key_len_mask(&allowlist);
        let denylist: Box<[String]> = config.get_denylist().clone().into_boxed_slice();
        let (deny_len_mask, deny_has_long): (u64, bool) = build_key_len_mask(&denylist);
        let telemetry: Box<[BaggageTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| BaggageTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(BaggageEngineInner {
                mode: config.get_mode(),
                max_members,
                max_bytes,
                max_key_len,
                max_value_len,
                allowlist,
                allow_len_mask,
                allow_has_long,
                denylist,
                deny_len_mask,
                deny_has_long,
                strip_properties: config.get_strip_properties(),
                default_entries: defaults.into_boxed_slice(),
                frozen_default_header,
                echo_response_header: config.get_echo_response_header(),
                response_header_name: header_name,
                preserve_existing_response_header: config.get_preserve_existing_response_header(),
                reject_body,
                prebuilt_reject_wire,
                prebuilt_reject_head_wire,
                telemetry,
            }),
        })
    }

    /// Aggregates all 32 atomic telemetry stripes into a point-in-time [`BaggageMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `BaggageMetricsSnapshot` - Aggregated counters across all worker threads.
    #[must_use]
    pub fn metrics(&self) -> BaggageMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: BaggageMetricsSnapshot = BaggageMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.parsed_headers += stripe.parsed_headers.load(Ordering::Relaxed);
            snap.members_parsed += stripe.members_parsed.load(Ordering::Relaxed);
            snap.members_filtered += stripe.members_filtered.load(Ordering::Relaxed);
            snap.sanitized_headers += stripe.sanitized_headers.load(Ordering::Relaxed);
            snap.rejected_requests += stripe.rejected_requests.load(Ordering::Relaxed);
            snap.response_headers_written +=
                stripe.response_headers_written.load(Ordering::Relaxed);
            snap.fast_path_hits += stripe.fast_path_hits.load(Ordering::Relaxed);
        }
        snap
    }

    /// Parses comma-joined incoming `baggage` header bytes into `out`, reusing existing `BaggageEntry` heap buffers in place across keep-alive requests.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Comma-joined incoming `baggage` header bytes.
    /// - `&mut BaggageContext` - Recycled destination baggage context.
    /// - `&BaggageTelemetryStripe` - Calling thread's atomic telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `Result<(), BaggageError>` - `Ok(())` on success or sanitized parse; `Err` only under [`BaggageMode::Enforce`].
    pub(crate) fn parse_bytes_into(
        &self,
        joined_bytes: &[u8],
        out: &mut BaggageContext,
        stripe: &BaggageTelemetryStripe,
    ) -> Result<(), BaggageError> {
        let Self { inner } = self;
        let total_bytes: usize = joined_bytes.len();
        out.set_raw_bytes(total_bytes);
        out.set_truncated(false);
        out.set_sanitized(false);
        if total_bytes > inner.max_bytes {
            if inner.mode == BaggageMode::Enforce {
                out.get_mut_entries().clear();
                return Err(BaggageError::LimitsExceeded);
            }
            out.set_truncated(true);
            out.set_sanitized(true);
        }
        let mut consumed_bytes: usize = 0;
        let mut parsed_count: u64 = 0;
        let mut filtered_count: u64 = 0;
        let mut active_len: usize = 0;
        let mut rest: &[u8] = joined_bytes;
        let mut m_idx: usize = 0;
        loop {
            let (raw_member, next_rest, is_last): (&[u8], &[u8], bool) =
                match find_byte_simd(rest, ASCII_COMMA_BYTE) {
                    Some(comma_pos) => (&rest[..comma_pos], &rest[comma_pos + 1..], false),
                    None => (rest, &[], true),
                };
            let member_overhead: usize = if m_idx > 0 { 1 } else { 0 };
            let next_bytes: usize = consumed_bytes + member_overhead + raw_member.len();
            if next_bytes > inner.max_bytes {
                out.set_truncated(true);
                out.set_sanitized(true);
                break;
            }
            consumed_bytes = next_bytes;
            let parsed: Result<(&str, &str, Option<&[u8]>), BaggageError> =
                parse_single_member_borrowed(raw_member, inner);
            match parsed {
                Ok((key_str, val_str, props_opt)) => {
                    if !is_key_allowed_fast(key_str, inner) {
                        filtered_count += 1;
                        out.set_sanitized(true);
                    } else {
                        let entries: &mut Vec<BaggageEntry> = out.get_mut_entries();
                        let existing_pos: Option<usize> = entries[..active_len]
                            .iter()
                            .position(|item: &BaggageEntry| item.get_key().as_str() == key_str);
                        if let Some(pos) = existing_pos {
                            let slot: &mut BaggageEntry = &mut entries[pos];
                            reuse_string_in_place(&mut slot.value, val_str);
                            write_validated_properties(&mut slot.properties, props_opt);
                            parsed_count += 1;
                        } else if active_len >= inner.max_members {
                            if inner.mode == BaggageMode::Enforce {
                                entries.clear();
                                return Err(BaggageError::LimitsExceeded);
                            }
                            out.set_truncated(true);
                            out.set_sanitized(true);
                        } else {
                            if active_len < entries.len() {
                                let slot: &mut BaggageEntry = &mut entries[active_len];
                                reuse_string_in_place(&mut slot.key, key_str);
                                reuse_string_in_place(&mut slot.value, val_str);
                                write_validated_properties(&mut slot.properties, props_opt);
                            } else {
                                let mut properties: Vec<BaggageProperty> = Vec::new();
                                write_validated_properties(&mut properties, props_opt);
                                entries.push(BaggageEntry {
                                    key: key_str.to_owned(),
                                    value: val_str.to_owned(),
                                    properties,
                                });
                            }
                            active_len += 1;
                            parsed_count += 1;
                        }
                    }
                }
                Err(err) => {
                    if inner.mode == BaggageMode::Enforce {
                        out.get_mut_entries().clear();
                        return Err(err);
                    }
                    out.set_sanitized(true);
                }
            }
            if is_last {
                break;
            }
            rest = next_rest;
            m_idx += 1;
        }
        let entries: &mut Vec<BaggageEntry> = out.get_mut_entries();
        for default_entry in inner.default_entries.iter() {
            let exists: bool = entries[..active_len]
                .iter()
                .any(|item: &BaggageEntry| item.get_key() == default_entry.get_key());
            if !exists && active_len < inner.max_members {
                if active_len < entries.len() {
                    let slot: &mut BaggageEntry = &mut entries[active_len];
                    reuse_string_in_place(&mut slot.key, default_entry.get_key().as_str());
                    reuse_string_in_place(&mut slot.value, default_entry.get_value().as_str());
                    if slot.properties != *default_entry.get_properties() {
                        slot.properties = default_entry.get_properties().clone();
                    }
                } else {
                    entries.push(default_entry.clone());
                }
                active_len += 1;
            }
        }
        entries.truncate(active_len);
        if parsed_count > 0 {
            stripe
                .members_parsed
                .fetch_add(parsed_count, Ordering::Relaxed);
        }
        if filtered_count > 0 {
            stripe
                .members_filtered
                .fetch_add(filtered_count, Ordering::Relaxed);
        }
        if out.get_sanitized() {
            stripe.sanitized_headers.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Executes synchronous ingress parsing on `ctx` with keep-alive slot reuse.
    ///
    /// Returns `Some(Status::Continue)` when the request proceeds, or `None` after staging
    /// a rejection marker when [`BaggageMode::Enforce`] requires async wire transmission.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on allow/sanitize, or `None` on enforce reject.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &BaggageTelemetryStripe = &inner.telemetry[current_telemetry_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let values_opt: Option<&VecDeque<String>> =
            find_request_header_values(ctx.get_request().get_headers(), BAGGAGE_HEADER_NAME);
        let Some(values) = values_opt.filter(|v: &&VecDeque<String>| !v.is_empty()) else {
            stripe.fast_path_hits.fetch_add(1, Ordering::Relaxed);
            if let Some(existing) = find_baggage_ref(ctx.get_attributes())
                && existing.get_raw_bytes() == 0
                && !existing.get_truncated()
                && !existing.get_sanitized()
                && existing.get_entries().as_slice() == &*inner.default_entries
            {
                return Some(Status::Continue);
            }
            mutate_baggage_slot(ctx, &mut |baggage_ctx: &mut BaggageContext| {
                baggage_ctx.reset_in_place();
                for default_entry in inner.default_entries.iter() {
                    if baggage_ctx.get_entries().len() < inner.max_members {
                        baggage_ctx.get_mut_entries().push(default_entry.clone());
                    }
                }
            });
            return Some(Status::Continue);
        };
        stripe.parsed_headers.fetch_add(1, Ordering::Relaxed);
        let mut parse_res: Result<(), BaggageError> = Ok(());
        if values.len() == 1 && values[0].len() <= STACK_SERIALIZE_CAP {
            let src: &[u8] = values[0].as_bytes();
            let slen: usize = src.len();
            let mut raw_stack: [MaybeUninit<u8>; STACK_SERIALIZE_CAP] =
                [const { MaybeUninit::uninit() }; STACK_SERIALIZE_CAP];
            let raw_bytes: &[u8] = unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), raw_stack.as_mut_ptr().cast::<u8>(), slen);
                slice::from_raw_parts(raw_stack.as_ptr().cast::<u8>(), slen)
            };
            mutate_baggage_slot(ctx, &mut |baggage_ctx: &mut BaggageContext| {
                parse_res = self.parse_bytes_into(raw_bytes, baggage_ctx, stripe);
            });
        } else {
            let joined: StackBaggageBuf = join_multi_baggage_headers(values);
            let raw_bytes: &[u8] = joined.as_str().as_bytes();
            mutate_baggage_slot(ctx, &mut |baggage_ctx: &mut BaggageContext| {
                parse_res = self.parse_bytes_into(raw_bytes, baggage_ctx, stripe);
            });
        }
        match parse_res {
            Ok(()) => Some(Status::Continue),
            Err(_) => {
                stripe.rejected_requests.fetch_add(1, Ordering::Relaxed);
                stage_reject_marker(ctx);
                None
            }
        }
    }

    /// Sends the `400 Bad Request` enforcement response via frozen HTTP/1.1 full/`HEAD` wire bytes or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                &inner.prebuilt_reject_head_wire
            } else {
                &inner.prebuilt_reject_wire
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(HttpStatus::BadRequest.code())
            .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
            .set_body(&inner.reject_body);
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Completes asynchronous request handling (either flushing a staged rejection or running directly).
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked; [`Status::Continue`] otherwise.
    pub async fn process_request_async(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if take_reject_marker(ctx) {
            self.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        if self.process_request_sync(ctx).is_none() {
            let _: bool = take_reject_marker(ctx);
            self.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Emits the serialized W3C `baggage` header onto the HTTP response when `echo_response_header` is enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a response header was written.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.echo_response_header {
            return false;
        }
        if inner.preserve_existing_response_header
            && response_has_header(
                ctx.get_response().get_headers(),
                &inner.response_header_name,
            )
        {
            return false;
        }
        let Some(baggage) = find_baggage_ref(ctx.get_attributes()) else {
            return false;
        };
        let entries: &Vec<BaggageEntry> = baggage.get_entries();
        if entries.is_empty() {
            return false;
        }
        if baggage.get_raw_bytes() == 0
            && let Some(frozen) = inner.frozen_default_header.as_deref()
            && entries.as_slice() == &*inner.default_entries
        {
            set_response_header_in_place(
                ctx.get_mut_response(),
                inner.response_header_name.as_str(),
                frozen,
            );
        } else {
            let mut stack_buf: StackBaggageBuf = StackBaggageBuf::new();
            serialize_baggage_entries_into(entries, &mut stack_buf);
            set_response_header_in_place(
                ctx.get_mut_response(),
                inner.response_header_name.as_str(),
                stack_buf.as_str(),
            );
        }
        let stripe: &BaggageTelemetryStripe = &inner.telemetry[current_telemetry_stripe_index()];
        stripe
            .response_headers_written
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Validates and sets a baggage key/value entry on `ctx` respecting engine limits.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `BaggageEntry` - Validated entry to store.
    ///
    /// # Returns
    ///
    /// - `Result<(), BaggageError>` - `Ok(())` on success or validation/limit error.
    pub fn set_entry(&self, ctx: &mut Context, entry: BaggageEntry) -> Result<(), BaggageError> {
        let Self { inner } = self;
        validate_baggage_entry(&entry, inner.max_key_len, inner.max_value_len)?;
        let mut baggage: BaggageContext = ctx
            .try_get_attribute::<BaggageContext, _>(BAGGAGE_ATTR)
            .unwrap_or_default();
        let exists: bool = baggage
            .get_entries()
            .iter()
            .any(|item: &BaggageEntry| item.get_key() == entry.get_key());
        if !exists && baggage.get_entries().len() >= inner.max_members {
            return Err(BaggageError::LimitsExceeded);
        }
        let _: bool = upsert_baggage_entry(baggage.get_mut_entries(), entry);
        let _: &mut Context = ctx.set_attribute(BAGGAGE_ATTR, baggage);
        Ok(())
    }
}

/// Process-wide lifecycle controller and ergonomic per-request `Context` helpers for W3C Baggage.
impl BaggagePlugin {
    /// Compiles `config` and installs it as the global [`BaggageEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `BaggageConfig` - Declarative baggage configuration.
    ///
    /// # Returns
    ///
    /// - `Result<BaggageEngine, BaggageError>` - Installed engine handle or validation/init error.
    pub fn init(config: BaggageConfig) -> Result<BaggageEngine, BaggageError> {
        let engine: BaggageEngine = BaggageEngine::from_config(config)?;
        GLOBAL_BAGGAGE_ENGINE
            .set(engine.clone())
            .map_err(|_: BaggageEngine| BaggageError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`BaggageEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BaggageEngine>` - Active global engine, if installed.
    #[must_use]
    pub fn engine() -> Option<BaggageEngine> {
        GLOBAL_BAGGAGE_ENGINE.get().cloned()
    }

    /// Returns aggregated telemetry metrics from the globally installed engine.
    ///
    /// # Returns
    ///
    /// - `Option<BaggageMetricsSnapshot>` - Telemetry snapshot, or `None` if uninitialized.
    #[must_use]
    pub fn metrics() -> Option<BaggageMetricsSnapshot> {
        GLOBAL_BAGGAGE_ENGINE.get().map(BaggageEngine::metrics)
    }

    /// Returns a cloned snapshot of the active [`BaggageContext`] stored on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<BaggageContext>` - Cloned baggage context, if present.
    #[must_use]
    pub fn get_context(ctx: &Context) -> Option<BaggageContext> {
        find_baggage_ref(ctx.get_attributes()).cloned()
    }

    /// Reads the value for `key` from `ctx`'s active W3C Baggage context.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    /// - `&str` - Baggage member key.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Cloned value when `key` is present.
    #[must_use]
    pub fn get_baggage(ctx: &Context, key: &str) -> Option<String> {
        find_baggage_ref(ctx.get_attributes())
            .and_then(|baggage: &BaggageContext| baggage.get_value(key).map(str::to_owned))
    }

    /// Reads the full [`BaggageEntry`] (including properties) for `key` from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    /// - `&str` - Baggage member key.
    ///
    /// # Returns
    ///
    /// - `Option<BaggageEntry>` - Cloned entry when `key` is present.
    #[must_use]
    pub fn get_baggage_entry(ctx: &Context, key: &str) -> Option<BaggageEntry> {
        find_baggage_ref(ctx.get_attributes())
            .and_then(|baggage: &BaggageContext| baggage.get_entry(key).cloned())
    }

    /// Validates and sets a key/value baggage member on `ctx` (updating in place on duplicate keys).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `impl Into<String>` - Baggage member key.
    /// - `impl Into<String>` - Baggage member value.
    ///
    /// # Returns
    ///
    /// - `Result<(), BaggageError>` - `Ok(())` on success or validation/limit error.
    pub fn set_baggage(
        ctx: &mut Context,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), BaggageError> {
        Self::set_baggage_entry(ctx, BaggageEntry::pair(key, value))
    }

    /// Validates and sets a full [`BaggageEntry`] (with optional properties) on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `BaggageEntry` - Baggage entry to store.
    ///
    /// # Returns
    ///
    /// - `Result<(), BaggageError>` - `Ok(())` on success or validation/limit error.
    pub fn set_baggage_entry(ctx: &mut Context, entry: BaggageEntry) -> Result<(), BaggageError> {
        if let Some(engine) = GLOBAL_BAGGAGE_ENGINE.get() {
            return engine.set_entry(ctx, entry);
        }
        validate_baggage_entry(&entry, DEFAULT_MAX_KEY_LEN, DEFAULT_MAX_VALUE_LEN)?;
        let mut baggage: BaggageContext = ctx
            .try_get_attribute::<BaggageContext, _>(BAGGAGE_ATTR)
            .unwrap_or_default();
        let exists: bool = baggage
            .get_entries()
            .iter()
            .any(|item: &BaggageEntry| item.get_key() == entry.get_key());
        if !exists && baggage.get_entries().len() >= DEFAULT_MAX_MEMBERS {
            return Err(BaggageError::LimitsExceeded);
        }
        let _: bool = upsert_baggage_entry(baggage.get_mut_entries(), entry);
        let _: &mut Context = ctx.set_attribute(BAGGAGE_ATTR, baggage);
        Ok(())
    }

    /// Removes `key` from `ctx`'s active W3C Baggage context.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&str` - Baggage member key to remove.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an entry with `key` was present and removed.
    pub fn remove_baggage(ctx: &mut Context, key: &str) -> bool {
        let Some(mut baggage) = ctx.try_get_attribute::<BaggageContext, _>(BAGGAGE_ATTR) else {
            return false;
        };
        let before: usize = baggage.get_entries().len();
        baggage
            .get_mut_entries()
            .retain(|entry: &BaggageEntry| entry.get_key().as_str() != key);
        let removed: bool = baggage.get_entries().len() != before;
        if removed {
            let _: &mut Context = ctx.set_attribute(BAGGAGE_ATTR, baggage);
        }
        removed
    }

    /// Formats `ctx`'s active baggage entries as a canonical downstream `baggage` header value.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Serialized W3C `baggage` header value, or `None` when empty.
    #[must_use]
    pub fn format_baggage_header(ctx: &Context) -> Option<String> {
        find_baggage_ref(ctx.get_attributes()).and_then(BaggageContext::to_header_value)
    }
}

/// Implements [`ServerHook`] for [`BaggageRequestHook`] (`#[request_middleware(-129)]`).
impl ServerHook for BaggageRequestHook {
    /// Zero-future synchronous fast path parsing and filtering incoming W3C `baggage` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured/valid/sanitized; `None` when rejected under `Enforce`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_BAGGAGE_ENGINE.get() {
            Some(engine) => engine.process_request_sync(ctx),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous completion flushing frozen `400 Bad Request` wire bytes or evaluating direct invocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked; [`Status::Continue`] otherwise.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        match GLOBAL_BAGGAGE_ENGINE.get() {
            Some(engine) => engine.process_request_async(stream, ctx).await,
            None => Status::Continue,
        }
    }
}

/// Implements [`ServerHook`] for [`BaggageResponseHook`] (`#[response_middleware(-36)]`).
impl ServerHook for BaggageResponseHook {
    /// Zero-future synchronous fast path emitting the serialized W3C `baggage` response header.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_BAGGAGE_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs a stateless response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
