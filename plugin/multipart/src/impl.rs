use super::*;

/// Formats [`MultipartError`] for display diagnostics.
impl Display for MultipartError {
    /// Writes a human-readable multipart validation error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::MissingBoundary => ERR_MISSING_BOUNDARY,
            Self::MalformedBody => ERR_MALFORMED_BODY,
            Self::TotalTooLarge => ERR_TOTAL_TOO_LARGE,
            Self::TooManyParts => ERR_TOO_MANY_PARTS,
            Self::TooManyFiles => ERR_TOO_MANY_FILES,
            Self::FileTooLarge => ERR_FILE_TOO_LARGE,
            Self::FieldTooLarge => ERR_FIELD_TOO_LARGE,
            Self::DisallowedMime => ERR_DISALLOWED_MIME,
        };
        f.write_str(msg)
    }
}

/// Marks [`MultipartError`] as a standard error type.
impl Error for MultipartError {}

/// Lookup and context extraction helpers for [`ParsedMultipart`].
impl ParsedMultipart {
    /// Retrieves the [`ParsedMultipart`] payload attached by [`MultipartHook`] from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed multipart form, if present.
    #[inline]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        ctx.try_get_attribute::<Self, _>(ATTR_PARSED_MULTIPART)
    }

    /// Returns the first text field value matching `name`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Field name.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Matching text field value, if present.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.get_fields()
            .iter()
            .find(|(k, _): &&(String, String)| k.as_str() == name)
            .map(|(_, v): &(String, String)| v.as_str())
    }

    /// Returns the first uploaded file matching `field_name`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Form field name.
    ///
    /// # Returns
    ///
    /// - `Option<&UploadedFile>` - Matching uploaded file, if present.
    pub fn file(&self, field_name: &str) -> Option<&UploadedFile> {
        self.get_files()
            .iter()
            .find(|f: &&UploadedFile| f.get_field_name().as_str() == field_name)
    }
}

/// Default construction for [`MultipartConfig`].
impl Default for MultipartConfig {
    /// Constructs a safe default [`MultipartConfig`] with 10 MiB total cap and magic-byte sniffing enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_parts: DEFAULT_MAX_PARTS,
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_field_bytes: DEFAULT_MAX_FIELD_BYTES,
            allowed_mime_prefixes: Vec::new(),
            sniff_mime: true,
        }
    }
}

/// Fluent builder methods for [`MultipartConfig`].
impl MultipartConfig {
    /// Sets the maximum total multipart request body size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum total bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_total_bytes(mut self, bytes: usize) -> Self {
        self.set_max_total_bytes(bytes);
        self
    }

    /// Sets the maximum uploaded file size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum file bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_file_bytes(mut self, bytes: usize) -> Self {
        self.set_max_file_bytes(bytes);
        self
    }

    /// Sets the maximum number of uploaded files per request.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum file count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_files(mut self, files: usize) -> Self {
        self.set_max_files(files);
        self
    }

    /// Restricts uploaded files to the specified MIME type prefixes (for example `["image/", "application/pdf"]`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of allowed MIME prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_mime_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allowed_mime_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Parsing and validation engine for [`MultipartPlugin`].
impl MultipartPlugin {
    /// Extracts the `boundary` token from a `multipart/form-data; boundary=...` header value.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Content-Type` header string.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Boundary string without surrounding quotes, if valid.
    pub fn extract_boundary(content_type: &str) -> Option<&str> {
        let bytes: &[u8] = content_type.as_bytes();
        let semi: usize = find_byte_simd(bytes, b';')?;
        let media: &str = unsafe { from_utf8_unchecked(&bytes[..semi]) }.trim();
        if media.len() != MULTIPART_FORM_DATA_PREFIX.len()
            || !media.eq_ignore_ascii_case(MULTIPART_FORM_DATA_PREFIX)
        {
            return None;
        }
        let mut rest: &[u8] = &bytes[semi + 1..];
        loop {
            let (param_bytes, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, b';') {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let p: &str = unsafe { from_utf8_unchecked(param_bytes) }.trim();
            if p.len() > BOUNDARY_PARAM_PREFIX.len()
                && p.as_bytes()[..BOUNDARY_PARAM_PREFIX.len()]
                    .eq_ignore_ascii_case(BOUNDARY_PARAM_PREFIX.as_bytes())
            {
                let raw: &str = p[BOUNDARY_PARAM_PREFIX.len()..].trim();
                let unquoted: &str = raw
                    .strip_prefix('"')
                    .and_then(|s: &str| s.strip_suffix('"'))
                    .unwrap_or(raw);
                if !unquoted.is_empty() && unquoted.len() <= 70 {
                    return Some(unquoted);
                }
            }
            if next_rest.is_empty() {
                break;
            }
            rest = next_rest;
        }
        None
    }

    /// Sanitizes an uploaded filename against directory traversal, path separators, and control bytes.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `filename` parameter supplied by the client.
    ///
    /// # Returns
    ///
    /// - `String` - Safe basename containing only printable non-separator characters.
    pub fn sanitize_filename(raw: &str) -> String {
        let bytes: &[u8] = raw.as_bytes();
        let mut start: usize = 0;
        let mut idx: usize = bytes.len();
        while idx > 0 {
            idx -= 1;
            let b: u8 = bytes[idx];
            if b == b'/' || b == b'\\' {
                start = idx + 1;
                break;
            }
        }
        let leaf: &str = unsafe { from_utf8_unchecked(&bytes[start..]) }.trim();
        let leaf_bytes: &[u8] = leaf.as_bytes();
        if leaf_bytes.len() <= 128 {
            let needs_filter: bool = leaf_bytes
                .iter()
                .any(|&b: &u8| !(0x20..0x7F).contains(&b) || b == b':');
            if !needs_filter {
                let trimmed: &str = leaf.trim_matches('.');
                return if trimmed.is_empty() {
                    FALLBACK_FILENAME.to_owned()
                } else {
                    trimmed.to_owned()
                };
            }
        }
        let mut clean: String = String::with_capacity(leaf.len().min(128));
        for ch in leaf.chars().take(128) {
            if ch.is_control() || ch == ':' {
                continue;
            }
            clean.push(ch);
        }
        let trimmed: &str = clean.trim_matches('.');
        if trimmed.is_empty() {
            FALLBACK_FILENAME.to_owned()
        } else {
            trimmed.to_owned()
        }
    }

    /// Inspects leading magic bytes of `data` to identify common binary file formats.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - File content bytes.
    ///
    /// # Returns
    ///
    /// - `Option<&'static str>` - Detected MIME type when a known magic signature matches.
    #[inline]
    pub fn sniff_magic_mime(data: &[u8]) -> Option<&'static str> {
        if data.len() < 2 {
            return None;
        }
        match data[0] {
            0x89 if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) => {
                Some(MIME_PNG)
            }
            0xff if data.starts_with(&[0xff, 0xd8, 0xff]) => Some(MIME_JPEG),
            b'G' if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") => Some(MIME_GIF),
            b'R' if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" => {
                Some(MIME_WEBP)
            }
            b'%' if data.starts_with(b"%PDF-") => Some(MIME_PDF),
            b'P' if data.starts_with(&[b'P', b'K', 0x03, 0x04]) => Some(MIME_ZIP),
            0x1f if data[1] == 0x8b => Some(MIME_GZIP),
            _ => None,
        }
    }

    /// Compiles a standalone [`MultipartPlugin`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `MultipartConfig` - Upload guard configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: MultipartConfig) -> Self {
        let allowed_mime_lower: Box<[Box<str>]> = config
            .get_allowed_mime_prefixes()
            .iter()
            .map(|m: &String| m.trim().to_ascii_lowercase())
            .filter(|m: &String| !m.is_empty())
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let mut allowed_mime_first_mask: [u64; 4] = [0u64; 4];
        let mut min_allowed_mime_len: usize = usize::MAX;
        for prefix in allowed_mime_lower.iter() {
            if prefix.len() < min_allowed_mime_len {
                min_allowed_mime_len = prefix.len();
            }
            let lo: usize = usize::from(prefix.as_bytes()[0]);
            let hi: usize = usize::from(prefix.as_bytes()[0].to_ascii_uppercase());
            allowed_mime_first_mask[lo >> 6] |= 1u64 << (lo & 63);
            allowed_mime_first_mask[hi >> 6] |= 1u64 << (hi & 63);
        }
        let bad_request_wire: Vec<u8> =
            build_error_wire(HttpStatus::BadRequest, DEFAULT_BAD_MULTIPART_BODY);
        let too_large_wire: Vec<u8> =
            build_error_wire(HttpStatus::PayloadTooLarge, DEFAULT_TOO_LARGE_BODY);
        let disallowed_mime_wire: Vec<u8> = build_error_wire(
            HttpStatus::UnsupportedMediaType,
            DEFAULT_DISALLOWED_MIME_BODY,
        );
        Self {
            config,
            allowed_mime_lower,
            min_allowed_mime_len,
            allowed_mime_first_mask,
            bad_request_wire,
            too_large_wire,
            disallowed_mime_wire,
        }
    }

    /// Initializes the global [`MultipartPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `MultipartConfig` - Upload configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: MultipartConfig) -> &'static Self {
        MULTIPART_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`MultipartPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        MULTIPART_PLUGIN.get()
    }

    /// Checks whether `mime` satisfies `allowed_mime_lower`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Effective MIME type.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when allowed.
    #[inline]
    fn is_mime_allowed(&self, mime: &str) -> bool {
        let Self {
            allowed_mime_lower,
            min_allowed_mime_len,
            allowed_mime_first_mask,
            ..
        } = self;
        if allowed_mime_lower.is_empty() {
            return true;
        }
        let mbytes: &[u8] = mime.as_bytes();
        if mbytes.len() < *min_allowed_mime_len {
            return false;
        }
        let b0: usize = usize::from(mbytes[0]);
        if (allowed_mime_first_mask[b0 >> 6] & (1u64 << (b0 & 63))) == 0 {
            return false;
        }
        allowed_mime_lower
            .iter()
            .map(Box::as_ref)
            .any(|prefix: &str| {
                mbytes.len() >= prefix.len()
                    && mbytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            })
    }

    /// Parses and validates a `multipart/form-data` request into [`ParsedMultipart`].
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<ParsedMultipart, MultipartError>` - Validated form fields & files or guard error.
    pub fn parse_request(&self, request: &Request) -> Result<ParsedMultipart, MultipartError> {
        let ct: &str = find_content_type_header(request.get_headers())
            .ok_or(MultipartError::MissingBoundary)?;
        self.parse_bytes(ct, request.get_body())
    }

    /// Parses and validates raw `multipart/form-data` bytes given `content_type`.
    ///
    /// # Arguments
    ///
    /// - `&str` - `Content-Type` header value containing `boundary=...`.
    /// - `&[u8]` - Raw HTTP request body bytes.
    ///
    /// # Returns
    ///
    /// - `Result<ParsedMultipart, MultipartError>` - Validated form fields & files or guard error.
    pub fn parse_bytes(
        &self,
        content_type: &str,
        body: &[u8],
    ) -> Result<ParsedMultipart, MultipartError> {
        let Self { config, .. } = self;
        if config.get_max_total_bytes() > 0 && body.len() > config.get_max_total_bytes() {
            return Err(MultipartError::TotalTooLarge);
        }
        let boundary: &str = MultipartPlugin::extract_boundary(content_type)
            .ok_or(MultipartError::MissingBoundary)?;
        let boundary_bytes: &[u8] = boundary.as_bytes();
        let delim_len: usize = 2 + boundary_bytes.len();
        let mut delim_stack: [MaybeUninit<u8>; 72] = [const { MaybeUninit::uninit() }; 72];
        delim_stack[0].write(BYTE_DASH);
        delim_stack[1].write(BYTE_DASH);
        let delim: &[u8] = unsafe {
            let dst: *mut u8 = delim_stack.as_mut_ptr().cast::<u8>();
            copy_nonoverlapping(boundary_bytes.as_ptr(), dst.add(2), boundary_bytes.len());
            from_raw_parts(dst.cast_const(), delim_len)
        };
        let first_pos: usize =
            find_boundary_simd(body, delim).ok_or(MultipartError::MalformedBody)?;
        let mut cursor: usize = first_pos + delim.len();
        let mut parsed: ParsedMultipart = ParsedMultipart::default();
        let mut part_count: usize = 0;
        loop {
            if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == DOUBLE_DASH {
                break;
            }
            if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == CRLF_BYTES {
                cursor += 2;
            } else if cursor < body.len() && body[cursor] == BYTE_LF {
                cursor += 1;
            } else {
                return Err(MultipartError::MalformedBody);
            }
            part_count += 1;
            if config.get_max_parts() > 0 && part_count > config.get_max_parts() {
                return Err(MultipartError::TooManyParts);
            }
            let remaining: &[u8] = &body[cursor..];
            let next_rel: usize =
                find_boundary_simd(remaining, delim).ok_or(MultipartError::MalformedBody)?;
            let mut part_slice: &[u8] = &remaining[..next_rel];
            if part_slice.ends_with(CRLF_BYTES) {
                part_slice = &part_slice[..part_slice.len() - 2];
            } else if part_slice.last() == Some(&BYTE_LF) {
                part_slice = &part_slice[..part_slice.len() - 1];
            }
            let header_end: usize =
                find_crlf_crlf(part_slice).ok_or(MultipartError::MalformedBody)?;
            let head_str: &str =
                from_utf8(&part_slice[..header_end]).map_err(|_| MultipartError::MalformedBody)?;
            let payload: &[u8] = &part_slice[header_end + CRLF_CRLF.len()..];
            let mut field_name: &str = "";
            let mut raw_filename: Option<&str> = None;
            let mut declared_ct: Option<&str> = None;
            let mut hrest: &[u8] = head_str.as_bytes();
            loop {
                let (line_bytes, next_hrest): (&[u8], &[u8]) = match find_byte_simd(hrest, BYTE_LF)
                {
                    Some(lf) => {
                        let line_end: usize = if lf > 0 && hrest[lf - 1] == BYTE_CR {
                            lf - 1
                        } else {
                            lf
                        };
                        (&hrest[..line_end], &hrest[lf + 1..])
                    }
                    None => (hrest, &[]),
                };
                if let Some(colon) = find_byte_simd(line_bytes, b':') {
                    let key_trim: &str =
                        unsafe { from_utf8_unchecked(&line_bytes[..colon]) }.trim();
                    let val_trim: &str =
                        unsafe { from_utf8_unchecked(&line_bytes[colon + 1..]) }.trim();
                    let klen: usize = key_trim.len();
                    if klen == HEADER_CONTENT_DISPOSITION.len()
                        && key_trim.eq_ignore_ascii_case(HEADER_CONTENT_DISPOSITION)
                    {
                        let (n, f): (&str, Option<&str>) = parse_content_disposition(val_trim);
                        field_name = n;
                        raw_filename = f;
                    } else if klen == HEADER_CONTENT_TYPE_LOWER.len()
                        && key_trim.eq_ignore_ascii_case(HEADER_CONTENT_TYPE_LOWER)
                    {
                        declared_ct = Some(val_trim);
                    }
                }
                if next_hrest.is_empty() {
                    break;
                }
                hrest = next_hrest;
            }
            if field_name.is_empty() {
                return Err(MultipartError::MalformedBody);
            }
            if let Some(fname) = raw_filename {
                if config.get_max_files() > 0 && parsed.files.len() >= config.get_max_files() {
                    return Err(MultipartError::TooManyFiles);
                }
                if config.get_max_file_bytes() > 0 && payload.len() > config.get_max_file_bytes() {
                    return Err(MultipartError::FileTooLarge);
                }
                let effective_mime: &str = if config.get_sniff_mime()
                    && let Some(sniffed) = MultipartPlugin::sniff_magic_mime(payload)
                {
                    sniffed
                } else {
                    declared_ct.unwrap_or(MIME_OCTET_STREAM)
                };
                if !self.is_mime_allowed(effective_mime) {
                    return Err(MultipartError::DisallowedMime);
                }
                parsed.files.push(UploadedFile {
                    field_name: field_name.to_owned(),
                    filename: MultipartPlugin::sanitize_filename(fname),
                    content_type: effective_mime.to_owned(),
                    data: payload.to_vec(),
                });
            } else {
                if config.get_max_field_bytes() > 0 && payload.len() > config.get_max_field_bytes()
                {
                    return Err(MultipartError::FieldTooLarge);
                }
                let text: String = from_utf8(payload)
                    .map_err(|_| MultipartError::MalformedBody)?
                    .to_owned();
                parsed.fields.push((field_name.to_owned(), text));
            }
            cursor += next_rel + delim.len();
        }
        Ok(parsed)
    }

    /// Selects the prebuilt HTTP error wire slice corresponding to a compact rejection code.
    ///
    /// # Arguments
    ///
    /// - `u8` - Compact rejection code from [`reject_code_for_error`].
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Prebuilt HTTP/1.1 error wire bytes.
    #[inline(always)]
    pub(crate) fn wire_for_reject_code(&self, code: u8) -> &[u8] {
        let Self {
            bad_request_wire,
            too_large_wire,
            disallowed_mime_wire,
            ..
        } = self;
        match code {
            REJECT_CODE_TOO_LARGE => too_large_wire,
            REJECT_CODE_DISALLOWED_MIME => disallowed_mime_wire,
            _ => bad_request_wire,
        }
    }
}

/// Implements [`ServerHook`] for [`MultipartHook`].
impl ServerHook for MultipartHook {
    /// Constructs a per-request [`MultipartHook`].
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

    /// Synchronously skips non-multipart requests and parses valid multipart uploads without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, non-multipart, or valid; `None` on upload error.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = MultipartPlugin::get() else {
            return Some(Status::Continue);
        };
        let req: &Request = ctx.get_request();
        let Some(ct) = find_content_type_header(req.get_headers()) else {
            return Some(Status::Continue);
        };
        if !is_multipart_content_type(ct) {
            return Some(Status::Continue);
        }
        match plugin.parse_bytes(ct, req.get_body()) {
            Ok(form) => {
                put_parsed_multipart(ctx, form);
                Some(Status::Continue)
            }
            Err(err) => {
                stash_multipart_reject(ctx, reject_code_for_error(err));
                None
            }
        }
    }

    /// Fast-path skips non-multipart requests and parses/validates `multipart/form-data` payloads into [`Context`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when non-multipart or valid; `Status::Reject` on `400`/`413`/`415`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = MultipartPlugin::get() else {
            return Status::Continue;
        };
        if let Some(code) = take_multipart_reject(ctx) {
            let _: Result<(), ResponseError> =
                stream.try_send(plugin.wire_for_reject_code(code)).await;
            return Status::Reject;
        }
        let req: &Request = ctx.get_request();
        let Some(ct) = find_content_type_header(req.get_headers()) else {
            return Status::Continue;
        };
        if !is_multipart_content_type(ct) {
            return Status::Continue;
        }
        match plugin.parse_bytes(ct, req.get_body()) {
            Ok(form) => {
                put_parsed_multipart(ctx, form);
                Status::Continue
            }
            Err(err) => {
                let code: u8 = reject_code_for_error(err);
                let _: Result<(), ResponseError> =
                    stream.try_send(plugin.wire_for_reject_code(code)).await;
                Status::Reject
            }
        }
    }
}
