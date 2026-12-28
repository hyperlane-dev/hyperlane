use super::*;

/// Implements the `std::error::Error` trait for `RequestError`.
impl Error for RequestError {}

/// Provides a default value for `RequestError`.
impl Default for RequestError {
    /// Provides a default value for `RequestError`.
    ///
    /// Returns a `RequestError::Unknown` with `HttpStatus::InternalServerError`.
    #[inline(always)]
    fn default() -> Self {
        RequestError::Unknown(HttpStatus::InternalServerError)
    }
}

/// Converts an I/O error to a `RequestError`.
///
/// Maps connection reset and aborted errors to `ClientDisconnected`,
/// all other I/O errors are mapped to `ReadConnection`.
impl From<io::Error> for RequestError {
    /// Converts an I/O error to a `RequestError`.
    ///
    /// # Arguments
    ///
    /// - `io::Error` - The I/O error to convert.
    ///
    /// # Returns
    ///
    /// - `RequestError` - The corresponding request error.
    #[inline(always)]
    fn from(error: io::Error) -> Self {
        let kind: ErrorKind = error.kind();
        if kind == ErrorKind::ConnectionReset || kind == ErrorKind::ConnectionAborted {
            return RequestError::ClientDisconnected(HttpStatus::BadRequest);
        }
        RequestError::ReadConnection(HttpStatus::BadRequest)
    }
}

/// Converts a timeout elapsed error to a `RequestError`.
///
/// Maps timeout errors to `ReadTimeout` with `HttpStatus::RequestTimeout`.
impl From<Elapsed> for RequestError {
    /// Converts a timeout elapsed error to a `RequestError`.
    ///
    /// # Arguments
    ///
    /// - `Elapsed` - The elapsed error to convert.
    ///
    /// # Returns
    ///
    /// - `RequestError` - The corresponding request error as `ReadTimeout`.
    #[inline(always)]
    fn from(_: Elapsed) -> Self {
        RequestError::ReadTimeout(HttpStatus::RequestTimeout)
    }
}

/// Converts a parse int error to a `RequestError`.
///
/// Maps parse int errors to `InvalidContentLength` with `HttpStatus::BadRequest`.
impl From<ParseIntError> for RequestError {
    /// Converts a parse int error to a `RequestError`.
    ///
    /// # Arguments
    ///
    /// - `ParseIntError` - The parse error to convert.
    ///
    /// # Returns
    ///
    /// - `RequestError` - The corresponding request error as `InvalidContentLength`.
    #[inline(always)]
    fn from(_: ParseIntError) -> Self {
        RequestError::InvalidContentLength(HttpStatus::BadRequest)
    }
}

/// Converts a response error to a `RequestError`.
///
/// Maps response errors to `WriteTimeout` with `HttpStatus::InternalServerError`.
impl From<ResponseError> for RequestError {
    /// Converts a response error to a `RequestError`.
    ///
    /// # Arguments
    ///
    /// - `ResponseError` - The response error to convert.
    ///
    /// # Returns
    ///
    /// - `RequestError` - The corresponding request error as `WriteTimeout`.
    #[inline(always)]
    fn from(_: ResponseError) -> Self {
        RequestError::WriteTimeout(HttpStatus::InternalServerError)
    }
}

/// Inherent implementation of [`RequestError`].
impl RequestError {
    /// Gets the HTTP status associated with this error.
    ///
    /// Returns the HttpStatus enum variant that corresponds to this error.
    ///
    /// # Returns
    ///
    /// - `HttpStatus` - The HTTP status associated with this error.
    pub fn get_http_status(&self) -> HttpStatus {
        match self {
            Self::HttpRead(status) => *status,
            Self::GetTcpStream(status) => *status,
            Self::GetTlsStream(status) => *status,
            Self::ReadConnection(status) => *status,
            Self::RequestAborted(status) => *status,
            Self::TlsStreamConnect(status) => *status,
            Self::NeedOpenRedirect(status) => *status,
            Self::MaxRedirectTimes(status) => *status,
            Self::MethodsNotSupport(status) => *status,
            Self::RedirectInvalidUrl(status) => *status,
            Self::ClientDisconnected(status) => *status,
            Self::RedirectUrlDeadLoop(status) => *status,
            Self::ClientClosedConnection(status) => *status,
            Self::ServerClosedConnection(status) => *status,
            Self::IncompleteWebSocketFrame(status) => *status,
            Self::RequestTooLong(status) => *status,
            Self::PathTooLong(status) => *status,
            Self::QueryTooLong(status) => *status,
            Self::HeaderLineTooLong(status) => *status,
            Self::TooManyHeaders(status) => *status,
            Self::HeaderKeyTooLong(status) => *status,
            Self::HeaderValueTooLong(status) => *status,
            Self::ContentLengthTooLarge(status) => *status,
            Self::InvalidContentLength(status) => *status,
            Self::InvalidUrlScheme(status) => *status,
            Self::InvalidUrlHost(status) => *status,
            Self::InvalidUrlPort(status) => *status,
            Self::InvalidUrlPath(status) => *status,
            Self::InvalidUrlQuery(status) => *status,
            Self::InvalidUrlFragment(status) => *status,
            Self::ReadTimeout(status) => *status,
            Self::WriteTimeout(status) => *status,
            Self::TcpConnectionFailed(status) => *status,
            Self::TlsHandshakeFailed(status) => *status,
            Self::TlsCertificateInvalid(status) => *status,
            Self::WebSocketFrameTooLarge(status) => *status,
            Self::WebSocketOpcodeUnsupported(status) => *status,
            Self::WebSocketMaskMissing(status) => *status,
            Self::WebSocketPayloadCorrupted(status) => *status,
            Self::WebSocketInvalidUtf8(status) => *status,
            Self::WebSocketInvalidCloseCode(status) => *status,
            Self::WebSocketInvalidExtension(status) => *status,
            Self::HttpRequestPartsInsufficient(status) => *status,
            Self::TcpStreamConnect(status) => *status,
            Self::TlsConnectorBuild(status) => *status,
            Self::InvalidUrl(status) => *status,
            Self::ConfigReadError(status) => *status,
            Self::TcpStreamConnectString(status) => *status,
            Self::TlsConnectorBuildString(status) => *status,
            Self::Request(_) => HttpStatus::BadRequest,
            Self::Unknown(status) => *status,
        }
    }

    /// Gets the numeric HTTP status code associated with this error.
    ///
    /// Returns the numeric status code (e.g., 400, 404, 500) that corresponds to this error.
    ///
    /// # Returns
    ///
    /// - `usize` - The numeric HTTP status code.
    pub fn get_http_status_code(&self) -> usize {
        self.get_http_status().code()
    }
}

/// Implementation of `Default` trait for `RequestConfig`.
impl Default for RequestConfig {
    /// Creates a new `RequestConfig` with default secure settings.
    ///
    /// This constructor initializes the configuration with standard security limits
    /// suitable for most HTTP request parsing scenarios.
    ///
    /// # Returns
    ///
    /// - `Self` - A new `RequestConfig` instance with default settings.
    #[inline(always)]
    fn default() -> Self {
        Self {
            buffer_size: DEFAULT_BUFFER_SIZE,
            max_path_size: DEFAULT_MAX_PATH_SIZE,
            max_header_count: DEFAULT_MAX_HEADER_COUNT,
            max_header_key_size: DEFAULT_MAX_HEADER_KEY_SIZE,
            max_header_value_size: DEFAULT_MAX_HEADER_VALUE_SIZE,
            max_body_size: DEFAULT_MAX_BODY_SIZE,
            read_timeout_ms: DEFAULT_READ_TIMEOUT_MS,
        }
    }
}

/// Inherent implementation of [`RequestConfig`].
impl RequestConfig {
    /// Creates a new `RequestConfig` from a JSON string.
    ///
    /// # Arguments
    ///
    /// - `C` - The configuration, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Result<RequestConfig, serde_json::Error>` - The parsed `RequestConfig` or an error.
    pub fn from_json<C>(json: C) -> Result<RequestConfig, serde_json::Error>
    where
        C: AsRef<str>,
    {
        from_str(json.as_ref())
    }

    /// Creates a new `RequestConfig` with low-security settings.
    ///
    /// This constructor initializes the configuration with less restrictive limits
    /// for environments where higher limits are needed.
    ///
    /// # Returns
    ///
    /// - `Self` - A new `RequestConfig` instance with low-security settings.
    #[inline(always)]
    pub fn low_security() -> Self {
        Self {
            buffer_size: DEFAULT_LOW_SECURITY_BUFFER_SIZE,
            max_path_size: DEFAULT_LOW_SECURITY_MAX_PATH_SIZE,
            max_header_count: DEFAULT_LOW_SECURITY_MAX_HEADER_COUNT,
            max_header_key_size: DEFAULT_LOW_SECURITY_MAX_HEADER_KEY_SIZE,
            max_header_value_size: DEFAULT_LOW_SECURITY_MAX_HEADER_VALUE_SIZE,
            max_body_size: DEFAULT_LOW_SECURITY_MAX_BODY_SIZE,
            read_timeout_ms: DEFAULT_LOW_SECURITY_READ_TIMEOUT_MS,
        }
    }

    /// Creates a new `RequestConfig` with high-security settings.
    ///
    /// This constructor initializes the configuration with more restrictive limits
    /// to provide maximum protection against various attacks in high-risk environments.
    ///
    /// # Returns
    ///
    /// - `Self` - A new `RequestConfig` instance with high-security settings.
    #[inline(always)]
    pub fn high_security() -> Self {
        Self {
            buffer_size: DEFAULT_HIGH_SECURITY_BUFFER_SIZE,
            max_path_size: DEFAULT_HIGH_SECURITY_MAX_PATH_SIZE,
            max_header_count: DEFAULT_HIGH_SECURITY_MAX_HEADER_COUNT,
            max_header_key_size: DEFAULT_HIGH_SECURITY_MAX_HEADER_KEY_SIZE,
            max_header_value_size: DEFAULT_HIGH_SECURITY_MAX_HEADER_VALUE_SIZE,
            max_body_size: DEFAULT_HIGH_SECURITY_MAX_BODY_SIZE,
            read_timeout_ms: DEFAULT_HIGH_SECURITY_READ_TIMEOUT_MS,
        }
    }
}

/// Provides a default value for `Request`.
///
/// Returns a new `Request` instance with all fields initialized to their default values.
impl Default for Request {
    /// Builds the default `Request` with all fields set to their defaults.
    #[inline(always)]
    fn default() -> Self {
        Self {
            method: Method::default(),
            host: String::new(),
            version: HttpVersion::default(),
            path: String::new(),
            querys: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            headers: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            body: Vec::new(),
        }
    }
}

/// Inherent implementation of [`Request`].
impl Request {
    /// Resets the request to its default state while retaining allocated capacity.
    ///
    /// This keeps the header map, query map, body, and string allocations so
    /// persistent (keep-alive) connections avoid repeated allocation per request.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    pub fn reset(&mut self) -> &mut Self {
        self.set_method(Method::default());
        self.get_mut_host().clear();
        self.set_version(HttpVersion::default());
        self.get_mut_path().clear();
        self.recycle_querys();
        self.recycle_headers();
        self.get_mut_body().clear();
        self
    }

    /// Resets the request to its default state, recycling entries into a connection-local pool.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local header/query entry cache.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub(crate) fn reset_into(
        &mut self,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) -> &mut Self {
        self.reset_preserving_headers(local_pool);
        self.get_mut_host().clear();
        self.get_mut_path().clear();
        Self::drain_map_into_pool(self.get_mut_headers(), local_pool);
        self
    }

    /// Resets non-header request fields while keeping small header maps, host, and path intact for keep-alive reuse.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local header/query entry cache.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub(crate) fn reset_preserving_headers(
        &mut self,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) -> &mut Self {
        self.set_method(Method::default());
        self.set_version(HttpVersion::default());
        Self::drain_map_into_pool(self.get_mut_querys(), local_pool);
        if self.get_headers().len() > MAX_REUSED_HEADERS {
            Self::drain_map_into_pool(self.get_mut_headers(), local_pool);
        }
        self.get_mut_body().clear();
        self
    }

    /// Drains all entries from a header or query map into the connection-local pool.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - Map to drain.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
    #[inline(always)]
    fn drain_map_into_pool(
        map: &mut RequestHeaders,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) {
        if !map.is_empty() {
            for entry in map.drain() {
                Self::push_entry_to_local_pool(local_pool, entry);
            }
        }
    }

    /// Pushes one reusable header/query entry into `local_pool` when within capacity bounds.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
    /// - `(String, VecDeque<String>)` - Entry to recycle.
    #[inline(always)]
    fn push_entry_to_local_pool(
        local_pool: &mut Vec<(String, VecDeque<String>)>,
        entry: (String, VecDeque<String>),
    ) {
        if local_pool.len() < MAX_POOLED_HEADER_ENTRIES
            && entry.0.capacity() <= MAX_POOLED_HEADER_STRING_CAPACITY
            && entry.1.capacity() <= MAX_POOLED_HEADER_VALUE_CAPACITY
        {
            local_pool.push(entry);
        }
    }

    /// Attempts to update an already-present keep-alive header entry in place without hashing or copying unchanged values.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - Existing header map from the previous request.
    /// - `&mut u32` - Bitmask of entries already matched in the current request.
    /// - `&str` - Lowercase incoming header name.
    /// - `&str` - Incoming header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `key` matched an existing entry and was updated in place.
    #[inline(always)]
    fn try_update_reused_header(
        headers: &mut RequestHeaders,
        touched_mask: &mut u32,
        key: &str,
        value: &str,
    ) -> bool {
        let key_bytes: &[u8] = key.as_bytes();
        for (idx, (existing_key, existing_vals)) in headers.iter_mut().enumerate() {
            if existing_key.as_bytes() == key_bytes {
                let bit: u32 = 1u32 << idx;
                if (*touched_mask & bit) == 0 {
                    *touched_mask |= bit;
                    if existing_vals.len() == 1 {
                        if existing_vals[0].as_str() != value {
                            existing_vals[0].clear();
                            existing_vals[0].push_str(value);
                        }
                    } else {
                        Self::write_pooled_header_value(existing_vals, value);
                    }
                } else {
                    existing_vals.push_back(value.to_owned());
                }
                return true;
            }
        }
        false
    }

    /// Stages a newly seen header entry for insertion after in-place keep-alive header matching completes.
    ///
    /// # Arguments
    ///
    /// - `&mut StackBuf<(String, VecDeque<String>), 4>` - Inline stack staging buffer.
    /// - `&mut Option<Vec<(String, VecDeque<String>)>>` - Overflow staging vector beyond four new headers.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
    /// - `&str` - Incoming header name.
    /// - `bool` - Whether `key` contains uppercase ASCII bytes.
    /// - `&str` - Incoming header value.
    #[inline(always)]
    fn stage_new_reused_header(
        new_stack: &mut StackBuf<(String, VecDeque<String>), 4>,
        new_overflow: &mut Option<Vec<(String, VecDeque<String>)>>,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
        key: &str,
        needs_lowercase: bool,
        value: &str,
    ) {
        let mut matched_key: bool = false;
        let (mut name, mut values): (String, VecDeque<String>) = if !needs_lowercase {
            let key_bytes: &[u8] = key.as_bytes();
            if let Some(pos) = local_pool
                .iter()
                .rposition(|entry: &(String, VecDeque<String>)| entry.0.as_bytes() == key_bytes)
            {
                matched_key = true;
                local_pool.swap_remove(pos)
            } else {
                local_pool
                    .pop()
                    .or_else(take_header_entry)
                    .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)))
            }
        } else {
            local_pool
                .pop()
                .or_else(take_header_entry)
                .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)))
        };
        if !matched_key {
            name.clear();
            if needs_lowercase {
                // SAFETY: `key` is valid ASCII; lowercasing ASCII uppercase bytes preserves UTF-8.
                let name_vec: &mut Vec<u8> = unsafe { name.as_mut_vec() };
                name_vec.extend_from_slice(key.as_bytes());
                name_vec.make_ascii_lowercase();
            } else {
                name.push_str(key);
            }
        }
        Self::write_pooled_header_value(&mut values, value);
        if let Err(entry) = new_stack.try_push((name, values)) {
            new_overflow.get_or_insert_with(Vec::new).push(entry);
        }
    }

    /// Inserts one staged header entry into `headers`, appending values if the key already exists.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - Destination header map.
    /// - `String` - Normalized lowercase header name.
    /// - `VecDeque<String>` - Single-value header deque.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
    #[inline(always)]
    fn insert_staged_reused_header(
        headers: &mut RequestHeaders,
        name: String,
        mut values: VecDeque<String>,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) {
        match headers.entry(name) {
            Entry::Occupied(mut occupied) => {
                occupied.get_mut().append(&mut values);
                Self::push_entry_to_local_pool(local_pool, (String::new(), values));
            }
            Entry::Vacant(vacant) => {
                vacant.insert(values);
            }
        }
    }

    /// Removes untouched previous headers into `local_pool` and inserts any newly staged headers.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - Reused header map.
    /// - `u32` - Bitmask of previous entries matched in the current request.
    /// - `usize` - Entry count before parsing the current request.
    /// - `&mut StackBuf<(String, VecDeque<String>), 4>` - Inline staged new entries.
    /// - `Option<Vec<(String, VecDeque<String>)>>` - Overflow staged new entries.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
    #[inline(always)]
    fn finalize_reused_headers(
        headers: &mut RequestHeaders,
        touched_mask: u32,
        prev_len: usize,
        new_stack: &mut StackBuf<(String, VecDeque<String>), 4>,
        new_overflow: Option<Vec<(String, VecDeque<String>)>>,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) {
        let all_mask: u32 = (1u32 << prev_len) - 1;
        if touched_mask == 0 {
            Self::drain_map_into_pool(headers, local_pool);
        } else if touched_mask != all_mask {
            let mut scan_idx: usize = 0;
            for stale in headers.extract_if(|_: &String, _: &mut VecDeque<String>| {
                let keep: bool = (touched_mask & (1u32 << scan_idx)) != 0;
                scan_idx += 1;
                !keep
            }) {
                Self::push_entry_to_local_pool(local_pool, stale);
            }
        }
        let new_len: usize = new_stack.len();
        if new_len == 0 {
            return;
        }
        if new_len == 1 {
            for slot in new_stack.as_mut_slice() {
                let (name, values): (String, VecDeque<String>) = mem::take(slot);
                let _: Option<VecDeque<String>> = headers.insert(name, values);
            }
            return;
        }
        for slot in new_stack.as_mut_slice() {
            let (name, values): (String, VecDeque<String>) = mem::take(slot);
            Self::insert_staged_reused_header(headers, name, values, local_pool);
        }
        if let Some(extra) = new_overflow {
            for (name, values) in extra {
                Self::insert_staged_reused_header(headers, name, values, local_pool);
            }
        }
    }

    /// Hands the query entries to the pool and empties the query map.
    fn recycle_querys(&mut self) {
        let querys: &mut RequestQuerys = self.get_mut_querys();
        if querys.is_empty() {
            return;
        }
        return_header_entries(querys.drain());
    }

    /// Hands the header entries to the pool and empties the header map.
    ///
    /// The map ends up empty, exactly as clearing it would, but the name and
    /// the value buffers of every header survive in the pool. The next
    /// request on the same connection takes them back and overwrites them,
    /// so a connection that keeps its headers stops allocating for them.
    ///
    /// # Returns
    ///
    /// - `()` - The headers have been recycled.
    fn recycle_headers(&mut self) {
        let headers: &mut RequestHeaders = self.get_mut_headers();
        if headers.is_empty() {
            return;
        }
        return_header_entries(headers.drain());
    }

    /// Parses the HTTP request line into method, target, separator indices, and version in one scan.
    ///
    /// # Arguments
    ///
    /// - `&str` - The first line string of the HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<ParsedHttpFirstLine<'_>, RequestError>` - Parsed method, raw target, optional `?`
    ///   and `#` offsets inside the target, and HTTP version.
    #[inline(always)]
    fn parse_http_first_line_fused(line: &str) -> Result<ParsedHttpFirstLine<'_>, RequestError> {
        let trimmed_lf: &str = line.strip_suffix(HTTP_HEADER_LINE_FEED).unwrap_or(line);
        let raw: &str = trimmed_lf
            .strip_suffix(HTTP_HEADER_CARRIAGE_RETURN)
            .unwrap_or(trimmed_lf);
        let bytes: &[u8] = raw.as_bytes();
        if bytes == WIRE_GET_ROOT_H11 {
            return Ok((Method::Get, &raw[4..5], None, None, HttpVersion::Http1_1));
        }
        let len: usize = bytes.len();
        if len == 0 || bytes[0] == SPACE_U8 {
            return Err(RequestError::HttpRequestPartsInsufficient(
                HttpStatus::BadRequest,
            ));
        }
        let (method, path_start): (Method, usize) = if len >= 4 && bytes[..4] == *WIRE_METHOD_GET_SP
        {
            (Method::Get, 4)
        } else if len >= 5 && bytes[..5] == *WIRE_METHOD_POST_SP {
            (Method::Post, 5)
        } else {
            let Some(first_sp) = bytes.iter().position(|byte: &u8| *byte == SPACE_U8) else {
                return Err(RequestError::HttpRequestPartsInsufficient(
                    HttpStatus::BadRequest,
                ));
            };
            let method_bytes: &[u8] = &bytes[..first_sp];
            let parsed_method: Method = match method_bytes {
                WIRE_METHOD_PUT => Method::Put,
                WIRE_METHOD_DELETE => Method::Delete,
                WIRE_METHOD_HEAD => Method::Head,
                WIRE_METHOD_OPTIONS => Method::Options,
                WIRE_METHOD_PATCH => Method::Patch,
                WIRE_METHOD_CONNECT => Method::Connect,
                WIRE_METHOD_TRACE => Method::Trace,
                _ => {
                    if !method_bytes
                        .iter()
                        .all(|byte: &u8| HTTP_HEADER_TOKEN_TABLE[*byte as usize])
                    {
                        return Err(RequestError::HttpRequestPartsInsufficient(
                            HttpStatus::BadRequest,
                        ));
                    }
                    Method::Unknown(raw[..first_sp].to_owned())
                }
            };
            (parsed_method, first_sp + 1)
        };
        let (second_sp, version, query_index, hash_index): (
            usize,
            HttpVersion,
            Option<usize>,
            Option<usize>,
        ) = if len > path_start + WIRE_SP_VERSION_1_1.len() && bytes.ends_with(WIRE_SP_VERSION_1_1)
        {
            let target_end: usize = len - WIRE_SP_VERSION_1_1.len();
            let path_bytes: &[u8] = &bytes[path_start..target_end];
            let path_len: usize = path_bytes.len();
            let mut idx: usize = 0;
            #[cfg(target_arch = "aarch64")]
            if path_len >= 16 {
                let ptr: *const u8 = path_bytes.as_ptr();
                // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..path_len`.
                unsafe {
                    let vspace: uint8x16_t = vdupq_n_u8(SPACE_U8);
                    let vdel: uint8x16_t = vdupq_n_u8(HTTP_HEADER_DELETE);
                    let vq: uint8x16_t = vdupq_n_u8(QUERY_U8);
                    let vh: uint8x16_t = vdupq_n_u8(HASH_U8);
                    while idx + 16 <= path_len {
                        let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                        let bad_or_sep: uint8x16_t = vorrq_u8(
                            vorrq_u8(vcleq_u8(chunk, vspace), vceqq_u8(chunk, vdel)),
                            vorrq_u8(vceqq_u8(chunk, vq), vceqq_u8(chunk, vh)),
                        );
                        if vmaxvq_u8(bad_or_sep) != 0 {
                            break;
                        }
                        idx += 16;
                    }
                }
            }
            #[cfg(target_arch = "x86_64")]
            if path_len >= 16 {
                let ptr: *const u8 = path_bytes.as_ptr();
                // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..path_len`.
                unsafe {
                    let vspace: __m128i = _mm_set1_epi8(SPACE_U8 as i8);
                    let vdel: __m128i = _mm_set1_epi8(HTTP_HEADER_DELETE as i8);
                    let vq: __m128i = _mm_set1_epi8(QUERY_U8 as i8);
                    let vh: __m128i = _mm_set1_epi8(HASH_U8 as i8);
                    while idx + 16 <= path_len {
                        let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                        let in_range: __m128i = _mm_and_si128(
                            _mm_cmpgt_epi8(chunk, vspace),
                            _mm_cmplt_epi8(chunk, vdel),
                        );
                        let sep: __m128i =
                            _mm_or_si128(_mm_cmpeq_epi8(chunk, vq), _mm_cmpeq_epi8(chunk, vh));
                        let ok: __m128i = _mm_andnot_si128(sep, in_range);
                        if _mm_movemask_epi8(ok) != 0xFFFF {
                            break;
                        }
                        idx += 16;
                    }
                }
            }
            let mut q_idx: Option<usize> = None;
            let mut h_idx: Option<usize> = None;
            while idx < path_len {
                let byte: u8 = path_bytes[idx];
                if byte <= SPACE_U8 || byte == HTTP_HEADER_DELETE {
                    return Err(RequestError::HttpRequestPartsInsufficient(
                        HttpStatus::BadRequest,
                    ));
                }
                if byte == QUERY_U8 && q_idx.is_none() && h_idx.is_none() {
                    q_idx = Some(idx);
                } else if byte == HASH_U8 && h_idx.is_none() {
                    h_idx = Some(idx);
                }
                idx += 1;
            }
            (target_end, HttpVersion::Http1_1, q_idx, h_idx)
        } else {
            let rest: &[u8] = &bytes[path_start..];
            let mut rel_second_sp: usize = rest.len();
            let mut q_idx: Option<usize> = None;
            let mut h_idx: Option<usize> = None;
            for (idx, &byte) in rest.iter().enumerate() {
                if byte == SPACE_U8 {
                    rel_second_sp = idx;
                    break;
                }
                if byte < SPACE_U8 || byte == HTTP_HEADER_DELETE {
                    return Err(RequestError::HttpRequestPartsInsufficient(
                        HttpStatus::BadRequest,
                    ));
                }
                if byte == QUERY_U8 && q_idx.is_none() && h_idx.is_none() {
                    q_idx = Some(idx);
                } else if byte == HASH_U8 && h_idx.is_none() {
                    h_idx = Some(idx);
                }
            }
            if rel_second_sp == 0 || rel_second_sp == rest.len() {
                return Err(RequestError::HttpRequestPartsInsufficient(
                    HttpStatus::BadRequest,
                ));
            }
            let target_end: usize = path_start + rel_second_sp;
            let version_bytes: &[u8] = &bytes[target_end + 1..];
            let parsed_version: HttpVersion = match version_bytes {
                WIRE_VERSION_1_0 => HttpVersion::Http1_0,
                _ => {
                    return Err(RequestError::HttpRequestPartsInsufficient(
                        HttpStatus::BadRequest,
                    ));
                }
            };
            (target_end, parsed_version, q_idx, h_idx)
        };
        let full_path: &str = &raw[path_start..second_sp];
        Ok((method, full_path, query_index, hash_index, version))
    }

    /// Parses the first line of HTTP request into method, path, and version components.
    ///
    /// # Arguments
    ///
    /// - `&str` - The first line string of HTTP request to parse.
    ///
    /// # Returns
    ///
    /// - `Result<(Method, &str, HttpVersion), RequestError>` - A tuple containing:
    ///   - The parsed HTTP method
    ///   - The full path string
    ///   - The parsed HTTP version
    ///   - Or an error if parsing fails
    #[inline(always)]
    pub(crate) fn get_http_first_line(
        line: &str,
    ) -> Result<(Method, &str, HttpVersion), RequestError> {
        let (method, full_path, _, _, version): (
            Method,
            &str,
            Option<usize>,
            Option<usize>,
            HttpVersion,
        ) = Self::parse_http_first_line_fused(line)?;
        Ok((method, full_path, version))
    }

    /// Finds the first `?` and `#` separator indices of a request target in a single pass.
    ///
    /// # Arguments
    ///
    /// - `&str` - The full request target string.
    ///
    /// # Returns
    ///
    /// - `(Option<usize>, Option<usize>)` - `(query_index, hash_index)`.
    #[inline(always)]
    pub(crate) fn find_path_separators(path: &str) -> (Option<usize>, Option<usize>) {
        let mut query_index: Option<usize> = None;
        let mut hash_index: Option<usize> = None;
        for (idx, byte) in path.bytes().enumerate() {
            if byte == QUERY_U8 && query_index.is_none() {
                query_index = Some(idx);
            } else if byte == HASH_U8 {
                hash_index = Some(idx);
                break;
            }
        }
        (query_index, hash_index)
    }

    /// Validates the path length against the maximum allowed size.
    ///
    /// # Arguments
    ///
    /// - `&str` - The path string to check.
    /// - `usize` - The maximum allowed path size.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Ok if valid, or an error if the path is too long.
    #[inline(always)]
    pub(crate) fn check_http_path_size(path: &str, max_size: usize) -> Result<(), RequestError> {
        if path.len() > max_size {
            return Err(RequestError::PathTooLong(HttpStatus::URITooLong));
        }
        Ok(())
    }

    /// Parses the query string from the full path.
    ///
    /// Handles both query parameters (after `?`) and hash fragments (after `#`),
    /// ensuring proper parsing when both are present.
    ///
    /// # Arguments
    ///
    /// - `&str` - The full path string containing the query.
    /// - `Option<usize>` - The index of the query separator (`?`), if present.
    /// - `Option<usize>` - The index of the hash separator (`#`), if present.
    ///
    /// # Returns
    ///
    /// - `&str` - The parsed query string slice, or empty string if no query.
    #[inline(always)]
    pub(crate) fn get_http_query(
        path: &str,
        query_index: Option<usize>,
        hash_index: Option<usize>,
    ) -> &str {
        query_index.map_or(EMPTY_STR, |query_index: usize| match hash_index {
            None => &path[query_index + 1..],
            Some(hash_index) if hash_index < query_index => EMPTY_STR,
            Some(hash_index) => &path[query_index + 1..hash_index],
        })
    }

    /// Parses the request path without query string or hash fragment.
    ///
    /// # Arguments
    ///
    /// - `&str` - The full path string.
    /// - `Option<usize>` - The index of the query separator (`?`), if present.
    /// - `Option<usize>` - The index of the hash separator (`#`), if present.
    ///
    /// # Returns
    ///
    /// - `&str` - The request path slice without query or hash.
    #[inline(always)]
    pub(crate) fn get_http_path(
        path: &str,
        query_index: Option<usize>,
        hash_index: Option<usize>,
    ) -> &str {
        let separator_index: Option<usize> = match (query_index, hash_index) {
            (Some(q), Some(h)) => Some(q.min(h)),
            (Some(q), None) => Some(q),
            (None, Some(h)) => Some(h),
            (None, None) => None,
        };
        match separator_index {
            Some(index) => &path[..index],
            None => path,
        }
    }

    /// Parses query parameters into the destination map using an already-borrowed worker-local entry pool.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw query string without a leading `?`.
    /// - `&mut RequestQuerys` - Destination query parameter map.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Borrowed worker-local entry pool.
    /// - `usize` - The maximum allowed number of query parameters (`usize::MAX` disables the cap).
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Ok on success, or `QueryTooLong` when the limit is exceeded.
    #[inline(always)]
    fn fill_http_querys_from_pool(
        query: &str,
        querys: &mut RequestQuerys,
        pool: &mut Vec<(String, VecDeque<String>)>,
        max_count: usize,
    ) -> Result<(), RequestError> {
        if querys.capacity() == 0 {
            querys.reserve(4);
        }
        let mut seen_mask: u64 = if querys.is_empty() { 0 } else { u64::MAX };
        let mut count: usize = 0;
        let query_bytes: &[u8] = query.as_bytes();
        let query_len: usize = query_bytes.len();
        let mut pos: usize = 0;
        while pos < query_len {
            match find_amp_or_eq(&query_bytes[pos..]) {
                Some((rel, delim)) if delim == EQUAL_U8 => {
                    let eq_pos: usize = pos + rel;
                    let val_start: usize = eq_pos + 1;
                    let pair_end: usize = match find_byte_swar(&query_bytes[val_start..], AND_U8) {
                        Some(amp_rel) => val_start + amp_rel,
                        None => query_len,
                    };
                    if eq_pos > pos {
                        let key: &str = &query[pos..eq_pos];
                        let value: &str = &query[val_start..pair_end];
                        count += 1;
                        if count > max_count {
                            return Err(RequestError::QueryTooLong(HttpStatus::URITooLong));
                        }
                        let key_bytes: &[u8] = key.as_bytes();
                        let bit: u64 = Self::header_bloom_bit(key_bytes);
                        if (seen_mask & bit) != 0
                            && let Some(existing) = querys.get_mut(key)
                        {
                            existing.push_back(value.to_owned());
                        } else {
                            seen_mask |= bit;
                            let mut matched_key: bool = false;
                            let (mut pooled_key, mut pooled_values): (String, VecDeque<String>) =
                                if let Some(pool_pos) =
                                    pool.iter().rposition(|entry: &(String, VecDeque<String>)| {
                                        entry.0.as_bytes() == key_bytes
                                    })
                                {
                                    matched_key = true;
                                    pool.swap_remove(pool_pos)
                                } else {
                                    pool.pop().unwrap_or_else(|| {
                                        (String::new(), VecDeque::with_capacity(1))
                                    })
                                };
                            if !matched_key {
                                pooled_key.clear();
                                pooled_key.push_str(key);
                            }
                            Self::write_pooled_header_value(&mut pooled_values, value);
                            let _: Option<VecDeque<String>> =
                                querys.insert(pooled_key, pooled_values);
                        }
                    }
                    pos = if pair_end < query_len {
                        pair_end + 1
                    } else {
                        query_len
                    };
                }
                other => {
                    let pair_end: usize = match other {
                        Some((rel, _)) => pos + rel,
                        None => query_len,
                    };
                    if pair_end > pos {
                        let pair: &str = &query[pos..pair_end];
                        let pair_bytes: &[u8] = pair.as_bytes();
                        let bit: u64 = Self::header_bloom_bit(pair_bytes);
                        if (seen_mask & bit) == 0 || !querys.contains_key(pair) {
                            count += 1;
                            if count > max_count {
                                return Err(RequestError::QueryTooLong(HttpStatus::URITooLong));
                            }
                            seen_mask |= bit;
                            let mut matched_key: bool = false;
                            let (mut pooled_key, mut pooled_values): (String, VecDeque<String>) =
                                if let Some(pool_pos) =
                                    pool.iter().rposition(|entry: &(String, VecDeque<String>)| {
                                        entry.0.as_bytes() == pair_bytes
                                    })
                                {
                                    matched_key = true;
                                    pool.swap_remove(pool_pos)
                                } else {
                                    pool.pop()
                                        .unwrap_or_else(|| (String::new(), VecDeque::new()))
                                };
                            if !matched_key {
                                pooled_key.clear();
                                pooled_key.push_str(pair);
                            }
                            pooled_values.clear();
                            let _: Option<VecDeque<String>> =
                                querys.insert(pooled_key, pooled_values);
                        }
                    }
                    pos = if pair_end < query_len {
                        pair_end + 1
                    } else {
                        query_len
                    };
                }
            }
        }
        Ok(())
    }

    /// Parses an HTTP query string into `querys` using the thread-local entry pool.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw query string without the leading `?`.
    /// - `&mut RequestQuerys` - Destination query parameter map.
    /// - `usize` - Maximum number of query entries allowed.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - `Ok(())` when parsed within bounds, or a [`RequestError`].
    #[inline(always)]
    pub(crate) fn fill_http_querys(
        query: &str,
        querys: &mut RequestQuerys,
        max_count: usize,
    ) -> Result<(), RequestError> {
        if query.is_empty() {
            return Ok(());
        }
        HEADER_ENTRY_POOL.with(
            |pool: &RefCell<Vec<(String, VecDeque<String>)>>| -> Result<(), RequestError> {
                let mut pool: RefMut<'_, Vec<(String, VecDeque<String>)>> = pool.borrow_mut();
                Self::fill_http_querys_from_pool(query, querys, &mut pool, max_count)
            },
        )
    }

    /// Checks if the header count exceeds the maximum allowed.
    ///
    /// # Arguments
    ///
    /// - `usize` - The current number of headers parsed.
    /// - `usize` - The maximum allowed number of headers.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Returns an error if the limit is exceeded and not in low security mode.
    #[inline(always)]
    pub(crate) fn check_http_header_count(
        count: usize,
        max_count: usize,
    ) -> Result<(), RequestError> {
        if count > max_count {
            return Err(RequestError::TooManyHeaders(
                HttpStatus::RequestHeaderFieldsTooLarge,
            ));
        }
        Ok(())
    }

    /// Checks if a header key exceeds the maximum allowed length.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header key to check.
    /// - `usize` - The maximum allowed length for a header key.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Returns an error if the limit is exceeded and not in low security mode.
    #[inline(always)]
    pub(crate) fn check_http_header_key_size(
        key: &str,
        max_size: usize,
    ) -> Result<(), RequestError> {
        if key.len() > max_size {
            return Err(RequestError::HeaderKeyTooLong(
                HttpStatus::RequestHeaderFieldsTooLarge,
            ));
        }
        Ok(())
    }

    /// Checks if a header value exceeds the maximum allowed length.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header value to check.
    /// - `usize` - The maximum allowed length for a header value.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Returns an error if the limit is exceeded and not in low security mode.
    #[inline(always)]
    pub(crate) fn check_http_header_value_size(
        value: &str,
        max_size: usize,
    ) -> Result<(), RequestError> {
        if value.len() > max_size {
            return Err(RequestError::HeaderValueTooLong(
                HttpStatus::RequestHeaderFieldsTooLarge,
            ));
        }
        Ok(())
    }

    /// Parses the Content-Length header value and checks it against max body size.
    ///
    /// # Arguments
    ///
    /// - `&str` - The Content-Length header value string.
    /// - `usize` - The maximum allowed body size.
    ///
    /// # Returns
    ///
    /// - `Result<usize, RequestError>` - The parsed content length or an error.
    #[inline(always)]
    pub(crate) fn check_http_body_size(
        value: &str,
        max_size: usize,
    ) -> Result<usize, RequestError> {
        if value.is_empty() || !value.bytes().all(|byte: u8| byte.is_ascii_digit()) {
            return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
        }
        let length: usize = value.parse::<usize>()?;
        if length > max_size {
            return Err(RequestError::ContentLengthTooLarge(
                HttpStatus::PayloadTooLarge,
            ));
        }
        Ok(length)
    }

    /// Parses a complete HTTP/1.1 request head (request line and all headers)
    /// directly from an already-buffered byte slice without per-line copying.
    ///
    /// Returns `Ok(None)` when the buffered slice does not yet contain the
    /// terminating blank line, leaving the caller to fall back to incremental
    /// line reads without losing any bytes.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The buffered unread bytes from the stream.
    /// - `&RequestConfig` - Security limits for path, headers and body.
    /// - `&mut String` - The stream's request-line buffer populated for downstream inspection.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local header entry cache.
    ///
    /// # Returns
    ///
    /// - `Result<Option<ParsedHttpHead>, RequestError>` - The framing,
    ///   number of bytes consumed, target byte offsets, and precomputed keep-alive flag when a full
    ///   head was parsed, `None` when more input is required, or a protocol error.
    pub(crate) fn parse_http_head_from_slice(
        &mut self,
        buffer: &[u8],
        config: &RequestConfig,
        line_buffer: &mut String,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) -> Result<Option<ParsedHttpHead>, RequestError> {
        let result: Result<Option<ParsedHttpHead>, RequestError> =
            self.parse_http_head_from_slice_inner(buffer, config, line_buffer, local_pool);
        match result {
            Ok(Some(parsed)) => Ok(Some(parsed)),
            Ok(None) => {
                self.reset_into(local_pool);
                line_buffer.clear();
                Ok(None)
            }
            Err(error) => {
                self.get_mut_host().clear();
                self.get_mut_path().clear();
                if !self.get_headers().is_empty() {
                    Self::drain_map_into_pool(self.get_mut_headers(), local_pool);
                }
                Err(error)
            }
        }
    }

    /// Outlined slow path trimming leading and trailing HTTP optional whitespace (`SP` / `HTAB`).
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw field value bytes after the colon separator.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Trimmed field value bytes.
    #[cold]
    #[inline(never)]
    fn trim_http_ows_slow(raw_val: &[u8]) -> &[u8] {
        let mut val_start: usize = 0;
        let mut val_end: usize = raw_val.len();
        while val_start < val_end
            && (raw_val[val_start] == SPACE_U8 || raw_val[val_start] == TAB_U8)
        {
            val_start += 1;
        }
        while val_end > val_start
            && (raw_val[val_end - 1] == SPACE_U8 || raw_val[val_end - 1] == TAB_U8)
        {
            val_end -= 1;
        }
        &raw_val[val_start..val_end]
    }

    /// Outlined slow path storing an HTTP/1.1 header whose name exceeds [`STACK_HEADER_KEY_LIMIT`].
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - Destination header map.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local entry pool.
    /// - `&mut StackBuf<(String, VecDeque<String>), 4>` - Inline staged new headers.
    /// - `&mut Option<Vec<(String, VecDeque<String>)>>` - Overflow staged new headers.
    /// - `(bool, &mut u32, &mut u64)` - Reuse flag, touched reused-header bitmask, and seen-header bloom mask.
    /// - `(&str, bool, &str)` - Validated ASCII header name slice, uppercase flag, and trimmed value slice.
    #[cold]
    #[inline(never)]
    fn store_long_http_header(
        headers: &mut RequestHeaders,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
        new_stack: &mut StackBuf<(String, VecDeque<String>), 4>,
        new_overflow: &mut Option<Vec<(String, VecDeque<String>)>>,
        masks: (bool, &mut u32, &mut u64),
        entry: (&str, bool, &str),
    ) {
        let (reuse_headers, touched_mask, seen_mask): (bool, &mut u32, &mut u64) = masks;
        let (key, has_upper, value): (&str, bool, &str) = entry;
        if reuse_headers {
            if !has_upper && Self::try_update_reused_header(headers, touched_mask, key, value) {
                return;
            }
            Self::stage_new_reused_header(
                new_stack,
                new_overflow,
                local_pool,
                key,
                has_upper,
                value,
            );
        } else {
            Self::insert_http_header_from_pool(
                headers, local_pool, seen_mask, key, has_upper, value,
            );
        }
    }

    /// Inner implementation of [`Self::parse_http_head_from_slice`] allowing unified cleanup on error or incomplete heads.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The buffered unread bytes from the stream.
    /// - `&RequestConfig` - Security limits for path, headers and body.
    /// - `&mut String` - The stream's request-line buffer populated for downstream inspection.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Connection-local header entry cache.
    ///
    /// # Returns
    ///
    /// - `Result<Option<ParsedHttpHead>, RequestError>` - Parsed head framing or `None` when incomplete.
    #[inline(always)]
    fn parse_http_head_from_slice_inner(
        &mut self,
        buffer: &[u8],
        config: &RequestConfig,
        line_buffer: &mut String,
        local_pool: &mut Vec<(String, VecDeque<String>)>,
    ) -> Result<Option<ParsedHttpHead>, RequestError> {
        let Some(first_lf) = r#fn::find_byte_swar(buffer, BR_U8) else {
            return Ok(None);
        };
        let first_line_end: usize = first_lf + 1;
        let first_line_bytes: &[u8] = &buffer[..first_line_end];
        let max_path_size: usize = config.get_max_path_size();
        let (target_start, target_end, query): (usize, usize, &str) = if first_line_bytes
            == WIRE_GET_ROOT_H11_CRLF
        {
            // SAFETY: `WIRE_GET_ROOT_H11_CRLF` is pure ASCII (`"GET / HTTP/1.1\r\n"`).
            let first_line: &str = unsafe { from_utf8_unchecked(first_line_bytes) };
            if line_buffer.as_str() != first_line {
                line_buffer.clear();
                line_buffer.push_str(first_line);
            }
            Self::check_http_path_size(DEFAULT_HTTP_PATH, max_path_size)?;
            let req_path: &mut String = self.get_mut_path();
            if req_path.as_str() != DEFAULT_HTTP_PATH {
                req_path.clear();
                req_path.push_str(DEFAULT_HTTP_PATH);
            }
            self.set_version(HttpVersion::Http1_1);
            self.set_method(Method::Get);
            (4, 5, EMPTY_STR)
        } else {
            let first_line: &str = if first_line_bytes.is_ascii() {
                // SAFETY: `is_ascii()` guarantees every byte is `< 0x80`, which is valid UTF-8.
                unsafe { from_utf8_unchecked(first_line_bytes) }
            } else {
                match from_utf8(first_line_bytes) {
                    Ok(text) => text,
                    Err(_) => return Err(RequestError::ReadConnection(HttpStatus::BadRequest)),
                }
            };
            line_buffer.clear();
            line_buffer.push_str(first_line);
            let (method, full_path, query_index, hash_index, version): (
                Method,
                &str,
                Option<usize>,
                Option<usize>,
                HttpVersion,
            ) = Self::parse_http_first_line_fused(first_line)?;
            let target_start: usize = full_path.as_ptr() as usize - first_line.as_ptr() as usize;
            let target_end: usize = target_start + full_path.len();
            Self::check_http_path_size(full_path, max_path_size)?;
            let query: &str = Self::get_http_query(full_path, query_index, hash_index);
            let path_slice: &str = Self::get_http_path(full_path, query_index, hash_index);
            let req_path: &mut String = self.get_mut_path();
            if req_path.as_str() != path_slice {
                req_path.clear();
                req_path.push_str(path_slice);
            }
            self.set_version(version);
            self.set_method(method);
            (target_start, target_end, query)
        };
        let max_query_count: usize = if max_path_size == DEFAULT_LOW_SECURITY_MAX_PATH_SIZE {
            usize::MAX
        } else {
            HTTP_MAX_QUERY_PARAM_COUNT
        };
        let Request {
            querys,
            headers,
            host,
            version,
            ..
        } = self;
        let max_header_count: usize = config.get_max_header_count();
        let max_header_key_size: usize = config.get_max_header_key_size();
        let max_header_value_size: usize = config.get_max_header_value_size();
        let max_body_size: usize = config.get_max_body_size();
        let mut content_size: usize = 0;
        let mut header_count: usize = 0;
        let mut content_length_seen: bool = false;
        let mut transfer_encoding_seen: bool = false;
        let mut host_seen: bool = false;
        let mut conn_close: bool = false;
        let mut conn_keep_alive: bool = false;
        let mut is_ws_upgrade: bool = false;
        let mut pos: usize = first_line_end;
        let mut incomplete_head: bool = false;
        if headers.capacity() == 0 {
            headers.reserve(4);
        }
        if !query.is_empty() {
            Self::fill_http_querys_from_pool(query, querys, local_pool, max_query_count)?;
        }
        let prev_len: usize = headers.len();
        let reuse_headers: bool = prev_len > 0 && prev_len <= MAX_REUSED_HEADERS;
        let mut touched_mask: u32 = 0;
        let mut new_stack: StackBuf<(String, VecDeque<String>), 4> = StackBuf::new();
        let mut new_overflow: Option<Vec<(String, VecDeque<String>)>> = None;
        let mut lower_buf: [MaybeUninit<u8>; STACK_HEADER_KEY_LIMIT] =
            [const { MaybeUninit::uninit() }; STACK_HEADER_KEY_LIMIT];
        let mut seen_mask: u64 = 0;
        loop {
            let rest: &[u8] = &buffer[pos..];
            if rest.starts_with(b"\r\n") {
                pos += 2;
                break;
            }
            let Some(rel_lf) = r#fn::find_byte_swar(rest, BR_U8) else {
                incomplete_head = true;
                break;
            };
            let line_end: usize = pos + rel_lf;
            let raw_line: &[u8] = if line_end > pos && buffer[line_end - 1] == b'\r' {
                &buffer[pos..line_end - 1]
            } else {
                &buffer[pos..line_end]
            };
            pos = line_end + 1;
            if raw_line.is_empty() {
                break;
            }
            let first_byte: u8 = raw_line[0];
            if first_byte == SPACE_U8 || first_byte == TAB_U8 {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            header_count += 1;
            Self::check_http_header_count(header_count, max_header_count)?;
            let fast_header: Option<(&'static str, usize, bool)> = match first_byte {
                WIRE_HDR_FIRST_H if raw_line.starts_with(WIRE_HDR_HOST) => Some((HOST, 4, true)),
                WIRE_HDR_FIRST_A if raw_line.starts_with(WIRE_HDR_ACCEPT) => {
                    Some((ACCEPT, 6, false))
                }
                WIRE_HDR_FIRST_A if raw_line.starts_with(WIRE_HDR_ACCEPT_ENCODING) => {
                    Some((ACCEPT_ENCODING, 15, false))
                }
                WIRE_HDR_FIRST_A if raw_line.starts_with(WIRE_HDR_AUTHORIZATION) => {
                    Some((AUTHORIZATION, 13, false))
                }
                WIRE_HDR_FIRST_U if raw_line.starts_with(WIRE_HDR_USER_AGENT) => {
                    Some((USER_AGENT, 10, false))
                }
                WIRE_HDR_FIRST_C if raw_line.starts_with(WIRE_HDR_CONTENT_LENGTH) => {
                    Some((CONTENT_LENGTH, 14, true))
                }
                WIRE_HDR_FIRST_C if raw_line.starts_with(WIRE_HDR_CONTENT_TYPE) => {
                    Some((CONTENT_TYPE, 12, false))
                }
                WIRE_HDR_FIRST_C if raw_line.starts_with(WIRE_HDR_CONNECTION) => {
                    Some((CONNECTION, 10, true))
                }
                WIRE_HDR_FIRST_C if raw_line.starts_with(WIRE_HDR_COOKIE) => {
                    Some((COOKIE, 6, false))
                }
                _ => None,
            };
            let (colon_pos, has_upper, fast_lower_key, maybe_special): (
                usize,
                bool,
                Option<&'static str>,
                bool,
            ) = match fast_header {
                Some((name, pos_colon, special)) => (pos_colon, false, Some(name), special),
                None => {
                    let (pos_colon, upper): (usize, bool) =
                        r#fn::scan_header_name_lower(raw_line, &mut lower_buf)?;
                    (pos_colon, upper, None, true)
                }
            };
            if colon_pos > max_header_key_size {
                return Err(RequestError::HeaderKeyTooLong(
                    HttpStatus::RequestHeaderFieldsTooLarge,
                ));
            }
            let raw_val: &[u8] = &raw_line[colon_pos + 1..];
            let trimmed_val: &[u8] = if raw_val.len() >= 2
                && raw_val[0] == SPACE_U8
                && raw_val[1] > SPACE_U8
                && raw_val[raw_val.len() - 1] > SPACE_U8
            {
                &raw_val[1..]
            } else {
                Self::trim_http_ows_slow(raw_val)
            };
            let Some(is_ascii_val) = r#fn::validate_header_value_swar(trimmed_val) else {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            };
            let value: &str = if is_ascii_val {
                // SAFETY: `is_ascii_val` guarantees every byte in `trimmed_val` is ASCII (< 0x80).
                unsafe { from_utf8_unchecked(trimmed_val) }
            } else {
                match from_utf8(trimmed_val) {
                    Ok(text) => text,
                    Err(_) => {
                        return Err(RequestError::ReadConnection(HttpStatus::BadRequest));
                    }
                }
            };
            Self::check_http_header_value_size(value, max_header_value_size)?;
            if colon_pos <= STACK_HEADER_KEY_LIMIT {
                let lower_key: &str = match fast_lower_key {
                    Some(name) => name,
                    None => {
                        // SAFETY: Every index in `0..colon_pos` was initialized from `HTTP_HEADER_TOKEN_LOWER_TABLE` (ASCII < 0x80).
                        let lower_bytes: &[u8] =
                            unsafe { RawCast::uninit_slice_assume_init(&lower_buf, colon_pos) };
                        // SAFETY: Every byte in `lower_bytes` came from `HTTP_HEADER_TOKEN_LOWER_TABLE` (ASCII < 0x80).
                        unsafe { from_utf8_unchecked(lower_bytes) }
                    }
                };
                if maybe_special {
                    match colon_pos {
                        4 if lower_key == HOST => {
                            if host_seen {
                                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                            }
                            if host.is_empty() || host.as_str() != value {
                                if !is_valid_http_host(value) {
                                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                                }
                                host.clear();
                                host.push_str(value);
                            }
                            host_seen = true;
                        }
                        7 if lower_key == UPGRADE => {
                            is_ws_upgrade = value.eq_ignore_ascii_case(WEBSOCKET);
                        }
                        10 if lower_key == CONNECTION => {
                            if value == KEEP_ALIVE {
                                conn_keep_alive = true;
                            } else {
                                for token in value.split(COMMA_U8 as char) {
                                    let token: &str =
                                        token.trim_matches(HTTP_HEADER_OPTIONAL_WHITESPACE);
                                    if token.eq_ignore_ascii_case(CLOSE) {
                                        conn_close = true;
                                    } else if token.eq_ignore_ascii_case(KEEP_ALIVE) {
                                        conn_keep_alive = true;
                                    }
                                }
                            }
                        }
                        14 if lower_key == CONTENT_LENGTH => {
                            if transfer_encoding_seen {
                                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                            }
                            if content_length_seen {
                                return Err(RequestError::InvalidContentLength(
                                    HttpStatus::BadRequest,
                                ));
                            }
                            content_length_seen = true;
                            content_size = Self::check_http_body_size(value, max_body_size)?;
                        }
                        17 if lower_key == HTTP_HEADER_TRANSFER_ENCODING => {
                            if *version != HTTP_HOST_REQUIRED_VERSION || content_length_seen {
                                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                            }
                            transfer_encoding_seen = true;
                        }
                        _ => {}
                    }
                }
                if reuse_headers {
                    if !Self::try_update_reused_header(headers, &mut touched_mask, lower_key, value)
                    {
                        Self::stage_new_reused_header(
                            &mut new_stack,
                            &mut new_overflow,
                            local_pool,
                            lower_key,
                            false,
                            value,
                        );
                    }
                } else {
                    Self::insert_http_header_from_pool(
                        headers,
                        local_pool,
                        &mut seen_mask,
                        lower_key,
                        false,
                        value,
                    );
                }
            } else {
                // SAFETY: Every byte passed `HTTP_HEADER_TOKEN_LOWER_TABLE`, which only accepts ASCII (< 0x80).
                let key: &str = unsafe { from_utf8_unchecked(&raw_line[..colon_pos]) };
                Self::store_long_http_header(
                    headers,
                    local_pool,
                    &mut new_stack,
                    &mut new_overflow,
                    (reuse_headers, &mut touched_mask, &mut seen_mask),
                    (key, has_upper, value),
                );
            }
        }
        if incomplete_head {
            return Ok(None);
        }
        if reuse_headers {
            Self::finalize_reused_headers(
                headers,
                touched_mask,
                prev_len,
                &mut new_stack,
                new_overflow,
                local_pool,
            );
        }
        if !host_seen {
            if *version == HTTP_HOST_REQUIRED_VERSION {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            host.clear();
        }
        let keep_alive: bool = if conn_close {
            is_ws_upgrade
        } else if conn_keep_alive {
            true
        } else {
            version.is_http1_1_or_higher() || is_ws_upgrade
        };
        if transfer_encoding_seen {
            let values: &VecDeque<String> = headers
                .get(HTTP_HEADER_TRANSFER_ENCODING)
                .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
            return Ok(Some((
                r#fn::parse_transfer_encoding(values)?,
                pos,
                target_start,
                target_end,
                keep_alive,
            )));
        }
        Ok(Some((
            RequestFraming::Fixed(content_size),
            pos,
            target_start,
            target_end,
            keep_alive,
        )))
    }

    /// Parses HTTP headers from a buffered reader into this request.
    ///
    /// This method reads header lines from the provided buffered reader until an empty line
    /// is encountered, which indicates the end of headers. It checks header count, length,
    /// and content according to the provided configuration. The request's headers map and
    /// host string are expected to be empty; they are filled without reallocating when they
    /// already have sufficient capacity.
    ///
    /// The line buffer belongs to the caller so that a keep-alive connection
    /// reads every header line of every request into the same allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut R` - A mutable reference to a buffered reader, which requires the
    ///   `AsyncBufReadExt + Unpin` bound.
    /// - `&RequestConfig` - Configuration for security limits and buffer settings.
    /// - `&mut String` - The buffer the header lines are read into.
    ///
    /// # Returns
    ///
    /// - `Result<RequestFraming, RequestError>` - The body framing, or an error if parsing fails.
    pub(crate) async fn get_http_headers<R>(
        &mut self,
        reader: &mut R,
        config: &RequestConfig,
        header_line_buffer: &mut String,
    ) -> Result<RequestFraming, RequestError>
    where
        R: AsyncBufReadExt + Unpin,
    {
        let Request {
            headers,
            host,
            version,
            ..
        } = self;
        let max_header_count: usize = config.get_max_header_count();
        let max_header_key_size: usize = config.get_max_header_key_size();
        let max_header_value_size: usize = config.get_max_header_value_size();
        let max_body_size: usize = config.get_max_body_size();
        let mut content_size: usize = 0;
        let mut header_count: usize = 0;
        let mut content_length_seen: bool = false;
        let mut transfer_encoding_seen: bool = false;
        let mut host_seen: bool = false;
        let max_header_line: usize = if max_header_key_size
            == DEFAULT_LOW_SECURITY_MAX_HEADER_KEY_SIZE
            || max_header_value_size == DEFAULT_LOW_SECURITY_MAX_HEADER_VALUE_SIZE
        {
            usize::MAX
        } else {
            max_header_key_size
                .saturating_add(max_header_value_size)
                .saturating_add(HTTP_HEADER_LINE_OVERHEAD)
        };
        loop {
            let line_len: usize = read_http_line_bounded(
                reader,
                header_line_buffer,
                max_header_line,
                RequestError::HeaderLineTooLong(HttpStatus::RequestHeaderFieldsTooLarge),
            )
            .await?;
            if line_len == 0 {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            let header_line: &str = header_line_buffer
                .strip_suffix(HTTP_HEADER_LINE_FEED)
                .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
            let header_line: &str = header_line
                .strip_suffix(HTTP_HEADER_CARRIAGE_RETURN)
                .unwrap_or(header_line);
            if header_line.is_empty() {
                break;
            }
            if header_line.starts_with(HTTP_HEADER_OPTIONAL_WHITESPACE) {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            header_count += 1;
            Self::check_http_header_count(header_count, max_header_count)?;
            let (key, value_part): (&str, &str) = header_line
                .split_once(COLON)
                .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
            let valid_key: bool = key.bytes().all(|byte: u8| {
                byte.is_ascii_alphanumeric() || HTTP_HEADER_TOKEN_PUNCTUATION.contains(&byte)
            });
            if key.is_empty() || !valid_key {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            Self::check_http_header_key_size(key, max_header_key_size)?;
            if value_part.bytes().any(|byte: u8| {
                (byte < HTTP_HEADER_CONTROL_LIMIT && byte != HTTP_HEADER_TAB)
                    || byte == HTTP_HEADER_DELETE
            }) {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            let value: &str = value_part.trim_matches(HTTP_HEADER_OPTIONAL_WHITESPACE);
            Self::check_http_header_value_size(value, max_header_value_size)?;
            match key {
                key if key.eq_ignore_ascii_case(HTTP_HEADER_TRANSFER_ENCODING) => {
                    if *version != HTTP_HOST_REQUIRED_VERSION || content_length_seen {
                        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                    }
                    transfer_encoding_seen = true;
                }
                key if key.eq_ignore_ascii_case(HOST) => {
                    if host_seen || !is_valid_http_host(value) {
                        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                    }
                    host_seen = true;
                    host.clear();
                    host.push_str(value);
                }
                key if key.eq_ignore_ascii_case(CONTENT_LENGTH) => {
                    if transfer_encoding_seen {
                        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                    }
                    if content_length_seen {
                        return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
                    }
                    content_length_seen = true;
                    content_size = Self::check_http_body_size(value, max_body_size)?;
                }
                _ => {}
            }
            Self::insert_http_header(headers, key, value);
        }
        if *version == HTTP_HOST_REQUIRED_VERSION && !host_seen {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        if transfer_encoding_seen {
            let values: &VecDeque<String> = headers
                .get(HTTP_HEADER_TRANSFER_ENCODING)
                .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
            return r#fn::parse_transfer_encoding(values);
        }
        Ok(RequestFraming::Fixed(content_size))
    }

    /// Replaces wire chunk framing with the decoded content length.
    #[cold]
    pub(crate) fn normalize_chunked_headers(&mut self) {
        let mut digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
        let length: &str = render_length(self.get_body().len(), &mut digits);
        let headers: &mut RequestHeaders = self.get_mut_headers();
        headers.remove(HTTP_HEADER_TRANSFER_ENCODING);
        headers.remove(HTTP_HEADER_TRAILER);
        Self::insert_http_header(headers, CONTENT_LENGTH, length);
    }

    /// Computes a fast 64-bit bloom bit for a lowercased ASCII header key.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Lowercased header key bytes.
    ///
    /// # Returns
    ///
    /// - `u64` - Single-bit mask in `1u64 << (0..64)`.
    #[inline(always)]
    fn header_bloom_bit(key: &[u8]) -> u64 {
        let len: usize = key.len();
        let first: usize = key.first().copied().unwrap_or(0) as usize;
        let last: usize = key.last().copied().unwrap_or(0) as usize;
        let mix: usize = len.wrapping_mul(31) ^ first.wrapping_mul(17) ^ last;
        1u64 << (mix & 63)
    }

    /// Writes a header value into a recycled value queue, keeping at most one slot.
    ///
    /// # Arguments
    ///
    /// - `&mut VecDeque<String>` - The recycled value queue to update in place.
    /// - `&str` - The new header value to store.
    #[inline(always)]
    fn write_pooled_header_value(values: &mut VecDeque<String>, value: &str) {
        if values.len() == 1 {
            if values[0].as_str() != value {
                values[0].clear();
                values[0].push_str(value);
            }
        } else {
            while values.len() > 1 {
                values.pop_back();
            }
            if let Some(slot) = values.front_mut() {
                slot.clear();
                slot.push_str(value);
            } else {
                values.push_back(value.to_owned());
            }
        }
    }

    /// Stores one ASCII header using an already-borrowed worker-local entry pool.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - The header map to store the header in.
    /// - `&mut Vec<(String, VecDeque<String>)>` - Borrowed worker-local header entry pool.
    /// - `&mut u64` - Per-request 64-bit bloom mask of inserted lowercased header names.
    /// - `&str` - The validated ASCII header name, as it arrived.
    /// - `bool` - Whether `key` contains any ASCII uppercase character.
    /// - `&str` - The header value.
    #[inline(always)]
    fn insert_http_header_from_pool(
        headers: &mut RequestHeaders,
        pool: &mut Vec<(String, VecDeque<String>)>,
        seen_mask: &mut u64,
        key: &str,
        has_upper: bool,
        value: &str,
    ) {
        if !has_upper {
            let bit: u64 = Self::header_bloom_bit(key.as_bytes());
            if (*seen_mask & bit) != 0
                && let Some(existing) = headers.get_mut(key)
            {
                existing.push_back(value.to_owned());
                return;
            }
            *seen_mask |= bit;
            let (mut name, mut values): (String, VecDeque<String>) = pool
                .pop()
                .or_else(take_header_entry)
                .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)));
            if name.as_str() != key {
                name.clear();
                name.push_str(key);
            }
            Self::write_pooled_header_value(&mut values, value);
            let _: Option<VecDeque<String>> = headers.insert(name, values);
            return;
        }
        let (mut name, mut values): (String, VecDeque<String>) = pool
            .pop()
            .or_else(take_header_entry)
            .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)));
        name.clear();
        // SAFETY: `key` is valid ASCII; lowercasing ASCII uppercase bytes preserves UTF-8.
        let name_vec: &mut Vec<u8> = unsafe { name.as_mut_vec() };
        name_vec.extend_from_slice(key.as_bytes());
        name_vec.make_ascii_lowercase();
        *seen_mask |= Self::header_bloom_bit(name.as_bytes());
        match headers.entry(name) {
            Entry::Occupied(mut occupied) => {
                occupied.get_mut().push_back(value.to_owned());
                pool.push((String::new(), values));
            }
            Entry::Vacant(vacant) => {
                Self::write_pooled_header_value(&mut values, value);
                vacant.insert(values);
            }
        }
    }

    /// Stores one header, reusing a pooled name and value where possible.
    ///
    /// The name is lowercased into the buffer of a recycled entry and the
    /// value is written into that entry's value buffer, so a header that was
    /// already seen on this connection costs no allocation at all.
    ///
    /// # Arguments
    ///
    /// - `&mut RequestHeaders` - The header map to store the header in.
    /// - `&str` - The header name, as it arrived.
    /// - `&str` - The header value.
    pub(crate) fn insert_http_header(headers: &mut RequestHeaders, key: &str, value: &str) {
        if !key.bytes().any(|b: u8| b.is_ascii_uppercase())
            && let Some(existing) = headers.get_mut(key)
        {
            existing.push_back(value.to_owned());
            return;
        }
        let (mut name, mut values): (String, VecDeque<String>) =
            take_header_entry().unwrap_or_else(|| (String::new(), VecDeque::new()));
        name.clear();
        name.push_str(key);
        name.make_ascii_lowercase();
        match headers.entry(name) {
            Entry::Occupied(mut occupied) => {
                // The header repeats: it keeps every value it was given.
                occupied.get_mut().push_back(value.to_string());
                return_header_entry((String::new(), values));
            }
            Entry::Vacant(vacant) => {
                // A recycled entry may carry the values of a header that was
                // sent more than once. Those values belong to that header, so
                // only the first one is kept and the rest are dropped.
                while values.len() > 1 {
                    values.pop_back();
                }
                if let Some(slot) = values.front_mut() {
                    slot.clear();
                    slot.push_str(value);
                } else {
                    values.push_back(value.to_owned());
                }
                vacant.insert(values);
            }
        }
    }

    /// Reads the request body from the buffered reader into the given buffer.
    ///
    /// The target buffer is cleared and resized to the expected content size,
    /// retaining its allocation when it already has sufficient capacity.
    ///
    /// # Arguments
    ///
    /// - `&mut R` - The buffered reader to read from, which requires the `AsyncRead + Unpin` bound.
    /// - `&mut Vec<u8>` - The buffer to read the body bytes into.
    /// - `usize` - The expected content size.
    ///
    /// # Returns
    ///
    /// - `Result<(), RequestError>` - Ok on success, or an error if reading fails.
    #[inline(always)]
    pub(crate) async fn fill_http_body<R>(
        reader: &mut R,
        body: &mut Vec<u8>,
        content_size: usize,
    ) -> Result<(), RequestError>
    where
        R: AsyncRead + Unpin,
    {
        body.clear();
        let mut remaining: usize = content_size;
        while remaining > 0 {
            let step: usize = remaining.min(HTTP_BODY_READ_CHUNK_SIZE);
            let start: usize = body.len();
            body.resize(start + step, 0);
            let mut filled: usize = 0;
            while filled < step {
                let read_len: usize =
                    AsyncReadExt::read(reader, &mut body[start + filled..]).await?;
                if read_len == 0 {
                    body.truncate(start + filled);
                    return Err(RequestError::ReadConnection(HttpStatus::BadRequest));
                }
                filled += read_len;
            }
            remaining -= step;
        }
        Ok(())
    }

    /// Tries to get a query parameter by key.
    ///
    /// The key type must implement `AsRef<str>` conversion. A key that repeats in
    /// the query carries every one of its values.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<VecDeque<String>>` - Every value of the parameter if it exists.
    #[inline(always)]
    pub fn try_get_query<K>(&self, key: K) -> Option<VecDeque<String>>
    where
        K: AsRef<str>,
    {
        self.get_querys().get(key.as_ref()).cloned()
    }

    /// Tries to get the first query parameter value by key.
    ///
    /// Use this when the parameter is expected to appear once; use
    /// `try_get_query` when every value matters.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The first parameter value if it exists.
    #[inline(always)]
    pub fn try_get_query_front<K>(&self, key: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        self.get_querys()
            .get(key.as_ref())
            .and_then(|values: &VecDeque<String>| values.front().cloned())
    }

    /// Tries to get the last query parameter value by key.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The last parameter value if it exists.
    #[inline(always)]
    pub fn try_get_query_back<K>(&self, key: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        self.get_querys()
            .get(key.as_ref())
            .and_then(|values: &VecDeque<String>| values.back().cloned())
    }

    /// Tries to get the number of values of a query parameter.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - The number of values if the parameter exists.
    #[inline(always)]
    pub fn try_get_query_size<K>(&self, key: K) -> Option<usize>
    where
        K: AsRef<str>,
    {
        self.get_querys()
            .get(key.as_ref())
            .map(|values: &VecDeque<String>| values.len())
    }

    /// Checks whether a query parameter exists.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the parameter exists.
    #[inline(always)]
    pub fn has_query<K>(&self, key: K) -> bool
    where
        K: AsRef<str>,
    {
        self.get_querys().contains_key(key.as_ref())
    }

    /// Gets a query parameter by key.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `VecDeque<String>` - Every value of the parameter.
    ///
    /// # Panics
    ///
    /// This function will panic if the query parameter key is not found.
    #[inline(always)]
    pub fn get_query<K>(&self, key: K) -> VecDeque<String>
    where
        K: AsRef<str>,
    {
        self.try_get_query(key).unwrap()
    }

    /// Gets the first query parameter value by key.
    ///
    /// # Arguments
    ///
    /// - `K` - The query parameter key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `String` - The first parameter value.
    ///
    /// # Panics
    ///
    /// This function will panic if the query parameter key is not found.
    #[inline(always)]
    pub fn get_query_front<K>(&self, key: K) -> String
    where
        K: AsRef<str>,
    {
        self.try_get_query_front(key).unwrap()
    }

    /// Retrieves the number of query parameters.
    ///
    /// # Returns
    ///
    /// - `usize` - The count of distinct query parameter keys.
    #[inline(always)]
    pub fn get_querys_size(&self) -> usize {
        self.get_querys().len()
    }

    /// Outlined slow path lowercasing a mixed-case header lookup key on the stack or heap.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header name containing at least one ASCII uppercase byte.
    /// - `usize` - Byte offset of the first ASCII uppercase character.
    ///
    /// # Returns
    ///
    /// - `Option<&VecDeque<String>>` - Reference to the stored values, if present.
    #[cold]
    #[inline(never)]
    fn get_header_ref_mixed_case(
        &self,
        key: &str,
        first_upper: usize,
    ) -> Option<&VecDeque<String>> {
        let headers: &RequestHeaders = self.get_headers();
        let bytes: &[u8] = key.as_bytes();
        let len: usize = bytes.len();
        if len <= STACK_HEADER_KEY_LIMIT {
            let mut stack_buf: [MaybeUninit<u8>; STACK_HEADER_KEY_LIMIT] =
                [const { MaybeUninit::uninit() }; STACK_HEADER_KEY_LIMIT];
            let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
            // SAFETY: `first_upper < len <= STACK_HEADER_KEY_LIMIT`; every byte in `0..len`
            // is initialized below and ASCII lowercasing preserves UTF-8 validity.
            let lower: &str = unsafe {
                if first_upper > 0 {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), dst, first_upper);
                }
                let mut idx: usize = first_upper;
                while idx < len {
                    let b: u8 = bytes[idx];
                    let is_upper: u8 = u8::from(b.is_ascii_uppercase());
                    dst.add(idx).write(b | (is_upper << 5));
                    idx += 1;
                }
                from_utf8_unchecked(RawCast::uninit_slice_assume_init(&stack_buf, len))
            };
            return headers.get(lower);
        }
        headers.get(&key.to_ascii_lowercase())
    }

    /// Looks up a header value list case-insensitively without allocating when
    /// the key is already lowercase or fits in the stack buffer.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header name to look up.
    ///
    /// # Returns
    ///
    /// - `Option<&VecDeque<String>>` - Reference to the stored values, if present.
    #[inline(always)]
    fn get_header_ref(&self, key: &str) -> Option<&VecDeque<String>> {
        let headers: &RequestHeaders = self.get_headers();
        if headers.is_empty() {
            return None;
        }
        let bytes: &[u8] = key.as_bytes();
        if bytes.is_empty() {
            return headers.get(key);
        }
        let first_upper: usize = if bytes[0].is_ascii_uppercase() {
            0
        } else {
            let Some(pos) = bytes.iter().position(|byte: &u8| byte.is_ascii_uppercase()) else {
                return headers.get(key);
            };
            pos
        };
        self.get_header_ref_mixed_case(key, first_upper)
    }

    /// Tries to retrieve the value of a request header by its key.
    ///
    /// The key is matched case-insensitively, because the parser stores every
    /// header name lowercased and an HTTP header name is case-insensitive by
    /// specification. Looking a header up with `Content-Type` and with
    /// `content-type` therefore find the same value.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<VecDeque<String>>` - The optional header values.
    #[inline(always)]
    pub fn try_get_header<K>(&self, key: K) -> Option<VecDeque<String>>
    where
        K: AsRef<str>,
    {
        self.get_header_ref(key.as_ref()).cloned()
    }

    /// Retrieves the value of a request header by its key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `VecDeque<String>` - The optional header values.
    ///
    /// # Panics
    ///
    /// This function will panic if the header key is not found.
    #[inline(always)]
    pub fn get_header<K>(&self, key: K) -> VecDeque<String>
    where
        K: AsRef<str>,
    {
        self.try_get_header(key).unwrap()
    }

    /// Tries to retrieve the first value of a request header by its key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The first header value if exists.
    #[inline(always)]
    pub fn try_get_header_front<K>(&self, key: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        self.get_header_ref(key.as_ref())
            .and_then(|header_values: &VecDeque<String>| header_values.front().cloned())
    }

    /// Retrieves the first value of a request header by its key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `String` - The first header value if exists.
    ///
    /// # Panics
    ///
    /// This function will panic if the header key is not found.
    #[inline(always)]
    pub fn get_header_front<K>(&self, key: K) -> String
    where
        K: AsRef<str>,
    {
        self.try_get_header_front(key).unwrap()
    }

    /// Tries to retrieve the last value of a request header by its key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The last header value if exists.
    #[inline(always)]
    pub fn try_get_header_back<K>(&self, key: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        self.get_header_ref(key.as_ref())
            .and_then(|header_values: &VecDeque<String>| header_values.back().cloned())
    }

    /// Retrieves the last value of a request header by its key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `String` - The last header value if exists.
    ///
    /// # Panics
    ///
    /// This function will panic if the header key is not found.
    #[inline(always)]
    pub fn get_header_back<K>(&self, key: K) -> String
    where
        K: AsRef<str>,
    {
        self.try_get_header_back(key).unwrap()
    }

    /// Tries to retrieve the number of values for a specific header.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - The count of values for the header if exists.
    #[inline(always)]
    pub fn try_get_header_size<K>(&self, key: K) -> Option<usize>
    where
        K: AsRef<str>,
    {
        self.get_header_ref(key.as_ref())
            .map(|header_values: &VecDeque<String>| header_values.len())
    }

    /// Retrieves the number of values for a specific header.
    ///
    /// # Arguments
    ///
    /// - `K` - The header's key, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `usize` - The count of values for the header.
    ///
    /// # Panics
    ///
    /// This function will panic if the header key is not found.
    #[inline(always)]
    pub fn get_header_size<K>(&self, key: K) -> usize
    where
        K: AsRef<str>,
    {
        self.try_get_header_size(key).unwrap()
    }

    /// Retrieves the total number of header values across all headers.
    ///
    /// # Returns
    ///
    /// - `usize` - The total count of all header values.
    #[inline(always)]
    pub fn get_headers_values_size(&self) -> usize {
        self.get_headers()
            .values()
            .map(|header_values: &VecDeque<String>| header_values.len())
            .sum()
    }

    /// Retrieves the number of unique headers.
    ///
    /// # Returns
    ///
    /// - `usize` - The count of unique header keys.
    #[inline(always)]
    pub fn get_headers_size(&self) -> usize {
        self.get_headers().len()
    }

    /// Checks if a specific header exists.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key to check, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the header exists.
    #[inline(always)]
    pub fn has_header<K>(&self, key: K) -> bool
    where
        K: AsRef<str>,
    {
        self.get_header_ref(key.as_ref()).is_some()
    }

    /// Checks if a header contains a specific value.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key to check, which must implement `AsRef<str>`.
    /// - `V` - The value to search for, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the header contains the value.
    #[inline(always)]
    pub fn has_header_value<K, V>(&self, key: K, value: V) -> bool
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        if let Some(values) = self.get_header_ref(key.as_ref()) {
            values.iter().any(|data: &String| data == value.as_ref())
        } else {
            false
        }
    }

    /// Checks `If-None-Match` against the entity-tag of an existing representation.
    ///
    /// This explicitly invoked helper borrows normalized request headers and allocates nothing.
    /// Strong and weak tags use case-sensitive weak comparison of their opaque values.
    /// Repeated fields form one list; optional spaces, tabs, and empty list members are ignored.
    /// A wildcard matches only when the entire field combination is a standalone `*`.
    /// Missing headers, empty lists, invalid tags, or any malformed suffix return `false`,
    /// even if an earlier tag matched. The current tag must be exactly one valid entity-tag,
    /// without surrounding whitespace. Quoted commas and empty opaque values are valid;
    /// backslashes are literal bytes, not escape characters.
    ///
    /// Call only for a representation that already exists. This does not send a response,
    /// automatically generate a 304, or implement complete HTTP precondition evaluation.
    /// Callers decide whether to send 304 for GET/HEAD or 412 for other methods and must
    /// handle precondition ordering themselves. Do not use this for `If-Match`, which
    /// requires strong comparison.
    ///
    /// # Arguments
    ///
    /// - `&str` - The current representation's complete strong or weak entity-tag.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether a completely valid `If-None-Match` matches the existing representation.
    #[must_use]
    pub fn matches_if_none_match(&self, current_etag: &str) -> bool {
        let current: &[u8] = match r#fn::parse_entity_tag(current_etag.as_bytes()) {
            Some((opaque, [])) => opaque,
            _ => return false,
        };
        let values: &VecDeque<String> = match self.get_headers().get(IF_NONE_MATCH) {
            Some(values) => values,
            None => return false,
        };
        if values.len() == 1
            && values.front().is_some_and(|value: &String| {
                value
                    .trim_matches(&HTTP_HEADER_OPTIONAL_WHITESPACE[..])
                    .as_bytes()
                    == ENTITY_TAG_WILDCARD
            })
        {
            return true;
        }
        let mut matched: bool = false;
        for value in values {
            let mut remaining: &[u8] = value.as_bytes();
            while !remaining.is_empty() {
                while remaining
                    .first()
                    .is_some_and(|byte: &u8| ENTITY_TAG_LIST_PADDING.contains(byte))
                {
                    remaining = &remaining[1..];
                }
                if remaining.is_empty() {
                    break;
                }
                let (candidate, suffix): (&[u8], &[u8]) = match r#fn::parse_entity_tag(remaining) {
                    Some(parsed) => parsed,
                    None => return false,
                };
                matched |= candidate == current;
                remaining = suffix;
                while remaining
                    .first()
                    .is_some_and(|byte: &u8| ENTITY_TAG_OPTIONAL_WHITESPACE.contains(byte))
                {
                    remaining = &remaining[1..];
                }
                if remaining.is_empty() {
                    break;
                }
                if remaining.first() != Some(&ENTITY_TAG_SEPARATOR) {
                    return false;
                }
                remaining = &remaining[1..];
            }
        }
        matched
    }

    /// Tries to parse cookies from the `Cookie` header.
    ///
    /// This method retrieves the `Cookie` header value and parses it into
    /// a collection of key-value pairs representing the cookies.
    ///
    /// # Returns
    ///
    /// - `Option<HashMapXxHash3_64<String, String>>` - The parsed cookies if the header exists, otherwise `None`.
    #[inline(always)]
    pub fn try_get_cookies(&self) -> Option<HashMapXxHash3_64<String, String>> {
        let values: &VecDeque<String> = self.get_header_ref(COOKIE)?;
        if values.is_empty() {
            return None;
        }
        if values.len() == 1 {
            return Some(Cookie::parse(&values[0]));
        }
        let mut merged: HashMapXxHash3_64<String, String> = HashMap::with_capacity_and_hasher(
            values.len().saturating_mul(4).max(8),
            BuildHasherDefault::default(),
        );
        for header_value in values {
            Cookie::parse_into(header_value, &mut merged);
        }
        Some(merged)
    }

    /// Parses cookies from the `Cookie` header.
    ///
    /// This method retrieves the `Cookie` header value and parses it into
    /// a collection of key-value pairs representing the cookies.
    ///
    /// # Returns
    ///
    /// - `HashMapXxHash3_64<String, String>` - The parsed cookies.
    ///
    /// # Panics
    ///
    /// This function will panic if the `Cookie` header is not found.
    #[inline(always)]
    pub fn get_cookies(&self) -> HashMapXxHash3_64<String, String> {
        self.try_get_cookies().unwrap()
    }

    /// Tries to borrow a cookie value by its key without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `K` - The cookie key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Borrowed cookie value slice if present and valid.
    #[inline(always)]
    pub fn try_get_cookie_ref<K>(&self, key: K) -> Option<&str>
    where
        K: AsRef<str>,
    {
        let key_ref: &str = key.as_ref();
        let values: &VecDeque<String> = self.get_headers().get(COOKIE)?;
        for header_value in values {
            if let Some(found) = Cookie::find_value(header_value, key_ref) {
                return Some(found);
            }
        }
        None
    }

    /// Tries to get a cookie value by its key.
    ///
    /// Scans the `Cookie` header slices directly without allocating an intermediate map.
    ///
    /// # Arguments
    ///
    /// - `K` - The cookie key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The cookie value if exists.
    #[inline(always)]
    pub fn try_get_cookie<K>(&self, key: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        self.try_get_cookie_ref(key).map(str::to_owned)
    }

    /// Gets a cookie value by its key.
    ///
    /// This method first parses the cookies from the `Cookie` header,
    /// then retrieves the value for the specified key.
    ///
    /// # Arguments
    ///
    /// - `K` - The cookie key, which implements `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `String` - The cookie value.
    ///
    /// # Panics
    ///
    /// This function will panic if the `Cookie` header is not found
    /// or the cookie key does not exist.
    #[inline(always)]
    pub fn get_cookie<K>(&self, key: K) -> String
    where
        K: AsRef<str>,
    {
        self.try_get_cookie(key).unwrap()
    }

    /// Retrieves the upgrade type from the request headers.
    ///
    /// This method looks for the `UPGRADE` header and attempts to parse its value
    /// as_ref an `UpgradeType`. If the header is missing or the value is invalid,
    /// it returns the default `UpgradeType`.
    ///
    /// # Returns
    ///
    /// - `UpgradeType` - The parsed upgrade type.
    #[inline(always)]
    pub fn get_upgrade_type(&self) -> UpgradeType {
        self.get_headers()
            .get(UPGRADE)
            .and_then(|values: &VecDeque<String>| values.back())
            .and_then(|data: &String| data.parse::<UpgradeType>().ok())
            .unwrap_or_default()
    }

    /// Retrieves the body content of the request as a UTF-8 encoded string.
    ///
    /// This method uses `String::from_utf8_lossy` to convert the byte slice returned by `self.get_body()` as a string.
    /// If the byte slice contains invalid UTF-8 sequences, they will be replaced with the Unicode replacement character ().
    ///
    /// # Returns
    ///
    /// - `String` - The body content as a string.
    #[inline(always)]
    pub fn get_body_string(&self) -> String {
        String::from_utf8_lossy(self.get_body()).into_owned()
    }

    /// Deserializes the body content of the request as_ref a specified type `T`.
    ///
    /// This method first retrieves the body content as a byte slice using `self.get_body()`.
    /// It then attempts to deserialize the byte slice as_ref the specified type `T` using `json_from_slice`.
    ///
    /// The target type `T` is a type parameter of this method and must implement `DeserializeOwned`.
    ///
    /// # Returns
    ///
    /// - `Result<T, serde_json::Error>` - The deserialization result.
    #[inline(always)]
    pub fn try_get_body_json<T>(&self) -> Result<T, serde_json::Error>
    where
        T: DeserializeOwned,
    {
        from_slice(self.get_body())
    }

    /// Deserializes the body content of the request as_ref a specified type `T`.
    ///
    /// This method first retrieves the body content as a byte slice using `self.get_body()`.
    /// It then attempts to deserialize the byte slice as_ref the specified type `T` using `json_from_slice`.
    ///
    /// The target type `T` is a type parameter of this method and must implement `DeserializeOwned`.
    ///
    /// # Returns
    ///
    /// - `T` - The deserialized body content.
    ///
    /// # Panics
    ///
    /// This function will panic if the deserialization fails.
    #[inline(always)]
    pub fn get_body_json<T>(&self) -> T
    where
        T: DeserializeOwned,
    {
        self.try_get_body_json().unwrap()
    }

    /// Checks whether the WebSocket upgrade is enabled for this request.
    ///
    /// This method determines if the `UPGRADE` header indicates a WebSocket connection.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether WebSocket upgrade is enabled.
    #[inline(always)]
    pub fn is_ws_upgrade_type(&self) -> bool {
        self.get_headers()
            .get(UPGRADE)
            .and_then(|values: &VecDeque<String>| values.back())
            .is_some_and(|value: &String| value.eq_ignore_ascii_case(WEBSOCKET))
    }

    /// Checks whether the request declares a `multipart/form-data` body.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the request content type is `multipart/form-data`.
    #[inline(always)]
    pub fn is_multipart_form_data(&self) -> bool {
        let Some(value) = self
            .get_headers()
            .get(CONTENT_TYPE)
            .and_then(|values: &VecDeque<String>| values.front())
        else {
            return false;
        };
        let media_type: &str = match value.split_once(SEMICOLON) {
            Some((head, _)) => head.trim(),
            None => value.trim(),
        };
        media_type.eq_ignore_ascii_case(MULTIPART_FORM_DATA)
    }

    /// Tries to get the request content type with its parameters stripped.
    ///
    /// A `Content-Type` header such as `text/html; charset=utf-8` yields the
    /// media type alone, so a caller comparing against a media type does not
    /// have to know that parameters may follow it.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The media type, or `None` when the header is absent.
    #[inline(always)]
    pub fn try_get_content_type(&self) -> Option<String> {
        let value: &String = self.get_headers().get(CONTENT_TYPE)?.front()?;
        let media_type: &str = match value.split_once(SEMICOLON) {
            Some((head, _)) => head.trim(),
            None => value.trim(),
        };
        if !media_type
            .as_bytes()
            .iter()
            .any(|byte: &u8| byte.is_ascii_uppercase())
        {
            return Some(media_type.to_owned());
        }
        Some(media_type.to_ascii_lowercase())
    }

    /// Tries to get one parameter of the request `Content-Type` header.
    ///
    /// The name is matched case-insensitively and a quoted value is unquoted,
    /// so both `boundary=abc` and `boundary="abc"` yield `abc`.
    ///
    /// # Arguments
    ///
    /// - `K` - The parameter name, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The parameter value, or `None` when absent.
    pub fn try_get_content_type_parameter<K>(&self, name: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        let content_type: &str = self
            .get_headers()
            .get(CONTENT_TYPE)
            .and_then(|values: &VecDeque<String>| values.front())
            .map(String::as_str)?;
        let name: &str = name.as_ref();
        let mut matched: Option<String> = None;
        MultipartFormData::for_each_header_parameter(
            content_type,
            |index: usize, parameter: &str| {
                if index == 0 {
                    return false;
                }
                let Some((key, value)) = parameter.trim().split_once(EQUAL) else {
                    return false;
                };
                if !key.trim().eq_ignore_ascii_case(name) {
                    return false;
                }
                let value: &str = value.trim();
                let value: &str = value
                    .strip_prefix(MULTIPART_PARAMETER_QUOTE)
                    .and_then(|value: &str| value.strip_suffix(MULTIPART_PARAMETER_QUOTE))
                    .unwrap_or(value);
                if !value.is_empty() {
                    matched = Some(value.to_string());
                    return true;
                }
                false
            },
        );
        matched
    }

    /// Tries to decode a `multipart/form-data` body into its parts.
    ///
    /// The boundary is read from the request `Content-Type` header rather than
    /// guessed, so a body whose content type declares no boundary, a truncated
    /// body, and a part without a name all yield `None`.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<BodyPart>>` - The decoded parts, or `None` when unavailable.
    pub fn try_get_body_form_data(&self) -> Option<Vec<BodyPart>> {
        let boundary: String = self.try_get_content_type_parameter(MULTIPART_BOUNDARY_PARAMETER)?;
        MultipartFormData::parse(self.get_body(), &boundary)
    }

    /// Decodes an `application/x-www-form-urlencoded` body into its fields.
    ///
    /// # Returns
    ///
    /// - `HashMapXxHash3_64<String, String>` - The decoded form fields.
    #[inline(always)]
    pub fn get_body_form(&self) -> HashMapXxHash3_64<String, String> {
        MultipartFormData::parse_url_encoded(self.get_body())
    }

    /// Tries to get a plain text field of a `multipart/form-data` body.
    ///
    /// A part that uploads a file is skipped, so a file field never silently
    /// decodes as text.
    ///
    /// # Arguments
    ///
    /// - `K` - The form field name, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The field value, or `None` when absent or a file.
    pub fn try_get_body_form_data_text<K>(&self, name: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        let parts: Vec<BodyPart> = self.try_get_body_form_data()?;
        MultipartFormData::try_get_part_text(&parts, name)
    }

    /// Checks if the current upgrade type is HTTP/2 cleartext (h2c).
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the upgrade type is h2c.
    #[inline(always)]
    pub fn is_h2c_upgrade_type(&self) -> bool {
        self.get_headers()
            .get(UPGRADE)
            .and_then(|values: &VecDeque<String>| values.back())
            .is_some_and(|value: &String| value.eq_ignore_ascii_case(H2C_LOWERCASE))
    }

    /// Checks if the current upgrade type is TLS (any version).
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the upgrade type is TLS.
    #[inline(always)]
    pub fn is_tls_upgrade_type(&self) -> bool {
        self.get_headers()
            .get(UPGRADE)
            .and_then(|values: &VecDeque<String>| values.back())
            .is_some_and(|value: &String| {
                value.len() >= TLS_LOWERCASE.len()
                    && value.as_bytes()[..TLS_LOWERCASE.len()]
                        .eq_ignore_ascii_case(TLS_LOWERCASE.as_bytes())
            })
    }

    /// Checks whether the upgrade type is unknown.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the upgrade type is unknown.
    #[inline(always)]
    pub fn is_unknown_upgrade_type(&self) -> bool {
        let Some(value) = self
            .get_headers()
            .get(UPGRADE)
            .and_then(|values: &VecDeque<String>| values.back())
        else {
            return true;
        };
        if value.eq_ignore_ascii_case(WEBSOCKET) || value.eq_ignore_ascii_case(H2C_LOWERCASE) {
            return false;
        }
        !(value.len() >= TLS_LOWERCASE.len()
            && value.as_bytes()[..TLS_LOWERCASE.len()]
                .eq_ignore_ascii_case(TLS_LOWERCASE.as_bytes()))
    }

    /// Determines if a keep-alive connection should be enabled for this request.
    ///
    /// This function checks the `Connection` header and the HTTP version to determine
    /// if keep-alive should be enabled. The logic is as follows:
    ///
    /// 1. If the `Connection` header exists:
    ///    - Returns `true` if the header value is "keep-alive" (case-insensitive).
    ///    - Returns `false` if the header value is "close" (case-insensitive).
    /// 2. If no `Connection` header is present:
    ///    - Returns `true` if the HTTP version is 1.1 or higher.
    ///    - Returns `false` otherwise.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether keep-alive should be enabled.
    #[inline(always)]
    pub fn is_enable_keep_alive(&self) -> bool {
        let headers: &RequestHeaders = self.get_headers();
        if !headers.is_empty()
            && let Some(values) = headers.get(CONNECTION)
        {
            let mut has_keep_alive: bool = false;
            for header_value in values {
                if header_value == KEEP_ALIVE {
                    has_keep_alive = true;
                    continue;
                }
                for token in header_value.split(COMMA_U8 as char) {
                    let token: &str = token.trim_matches(HTTP_HEADER_OPTIONAL_WHITESPACE);
                    if token.eq_ignore_ascii_case(CLOSE) {
                        return self.is_ws_upgrade_type();
                    }
                    if token.eq_ignore_ascii_case(KEEP_ALIVE) {
                        has_keep_alive = true;
                    }
                }
            }
            if has_keep_alive {
                return true;
            }
        }
        self.get_version().is_http1_1_or_higher() || self.is_ws_upgrade_type()
    }

    /// Determines if keep-alive should be disabled for this request.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether keep-alive should be disabled.
    #[inline(always)]
    pub fn is_disable_keep_alive(&self) -> bool {
        !self.is_enable_keep_alive()
    }
}
