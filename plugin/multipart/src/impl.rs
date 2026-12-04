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
        let allowed_mime_lower: Box<[String]> = config
            .get_allowed_mime_prefixes()
            .iter()
            .map(|m: &String| m.trim().to_ascii_lowercase())
            .filter(|m: &String| !m.is_empty())
            .collect::<Vec<String>>()
            .into_boxed_slice();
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
            allowed_mime_lower, ..
        } = self;
        if allowed_mime_lower.is_empty() {
            return true;
        }
        allowed_mime_lower.iter().any(|prefix: &String| {
            mime.len() >= prefix.len()
                && mime.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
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
        let ct: &str = request
            .get_headers()
            .get(CONTENT_TYPE)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .map(String::as_str)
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
        let boundary: &str =
            extract_boundary(content_type).ok_or(MultipartError::MissingBoundary)?;
        let boundary_bytes: &[u8] = boundary.as_bytes();
        let mut delim_stack: [u8; 72] = [0u8; 72];
        let delim_heap: Vec<u8>;
        let delim: &[u8] = if boundary_bytes.len() <= 70 {
            delim_stack[0] = b'-';
            delim_stack[1] = b'-';
            delim_stack[2..2 + boundary_bytes.len()].copy_from_slice(boundary_bytes);
            &delim_stack[..2 + boundary_bytes.len()]
        } else {
            let mut vec: Vec<u8> = Vec::with_capacity(boundary_bytes.len() + 2);
            vec.extend_from_slice(DOUBLE_DASH);
            vec.extend_from_slice(boundary_bytes);
            delim_heap = vec;
            &delim_heap
        };
        let first_pos: usize = find_bytes(body, delim).ok_or(MultipartError::MalformedBody)?;
        let mut cursor: usize = first_pos + delim.len();
        let mut parsed: ParsedMultipart = ParsedMultipart::default();
        let mut part_count: usize = 0;
        loop {
            if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == DOUBLE_DASH {
                break;
            }
            if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == b"\r\n" {
                cursor += 2;
            } else if cursor < body.len() && body[cursor] == b'\n' {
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
                find_bytes(remaining, delim).ok_or(MultipartError::MalformedBody)?;
            let mut part_slice: &[u8] = &remaining[..next_rel];
            if part_slice.ends_with(b"\r\n") {
                part_slice = &part_slice[..part_slice.len() - 2];
            } else if part_slice.ends_with(b"\n") {
                part_slice = &part_slice[..part_slice.len() - 1];
            }
            let header_end: usize =
                find_bytes(part_slice, CRLF_CRLF).ok_or(MultipartError::MalformedBody)?;
            let head_str: &str =
                from_utf8(&part_slice[..header_end]).map_err(|_| MultipartError::MalformedBody)?;
            let payload: &[u8] = &part_slice[header_end + CRLF_CRLF.len()..];
            let mut field_name: String = String::new();
            let mut raw_filename: Option<String> = None;
            let mut declared_ct: Option<String> = None;
            for line in head_str.split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    let key_trim: &str = k.trim();
                    let val_trim: &str = v.trim();
                    if key_trim.eq_ignore_ascii_case(HEADER_CONTENT_DISPOSITION) {
                        let (n, f): (String, Option<String>) = parse_content_disposition(val_trim);
                        field_name = n;
                        raw_filename = f;
                    } else if key_trim.eq_ignore_ascii_case(HEADER_CONTENT_TYPE_LOWER) {
                        declared_ct = Some(val_trim.to_owned());
                    }
                }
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
                let effective_mime: String = if config.get_sniff_mime()
                    && let Some(sniffed) = sniff_magic_mime(payload)
                {
                    sniffed.to_owned()
                } else {
                    declared_ct.unwrap_or_else(|| MIME_OCTET_STREAM.to_owned())
                };
                if !self.is_mime_allowed(&effective_mime) {
                    return Err(MultipartError::DisallowedMime);
                }
                parsed.files.push(UploadedFile {
                    field_name,
                    filename: sanitize_filename(&fname),
                    content_type: effective_mime,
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
                parsed.fields.push((field_name, text));
            }
            cursor += next_rel + delim.len();
        }
        Ok(parsed)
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
        let is_multipart: bool = ctx
            .get_request()
            .get_headers()
            .get(CONTENT_TYPE)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .is_some_and(|ct: &String| {
                let t: &str = ct.trim();
                t.len() >= MULTIPART_FORM_DATA_PREFIX.len()
                    && t.as_bytes()[..MULTIPART_FORM_DATA_PREFIX.len()]
                        .eq_ignore_ascii_case(MULTIPART_FORM_DATA_PREFIX.as_bytes())
            });
        if !is_multipart {
            return Some(Status::Continue);
        }
        let Ok(form) = plugin.parse_request(ctx.get_request()) else {
            return None;
        };
        ctx.set_attribute(ATTR_PARSED_MULTIPART, form);
        Some(Status::Continue)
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
        let is_multipart: bool = ctx
            .get_request()
            .get_headers()
            .get(CONTENT_TYPE)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .is_some_and(|ct: &String| {
                let t: &str = ct.trim();
                t.len() >= MULTIPART_FORM_DATA_PREFIX.len()
                    && t.as_bytes()[..MULTIPART_FORM_DATA_PREFIX.len()]
                        .eq_ignore_ascii_case(MULTIPART_FORM_DATA_PREFIX.as_bytes())
            });
        if !is_multipart {
            return Status::Continue;
        }
        match plugin.parse_request(ctx.get_request()) {
            Ok(form) => {
                ctx.set_attribute(ATTR_PARSED_MULTIPART, form);
                Status::Continue
            }
            Err(
                MultipartError::TotalTooLarge
                | MultipartError::TooManyParts
                | MultipartError::TooManyFiles
                | MultipartError::FileTooLarge
                | MultipartError::FieldTooLarge,
            ) => {
                let MultipartPlugin { too_large_wire, .. } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(too_large_wire).await;
                Status::Reject
            }
            Err(MultipartError::DisallowedMime) => {
                let MultipartPlugin {
                    disallowed_mime_wire,
                    ..
                } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(disallowed_mime_wire).await;
                Status::Reject
            }
            Err(MultipartError::MissingBoundary | MultipartError::MalformedBody) => {
                let MultipartPlugin {
                    bad_request_wire, ..
                } = plugin;
                let _: Result<(), ResponseError> = stream.try_send(bad_request_wire).await;
                Status::Reject
            }
        }
    }
}
