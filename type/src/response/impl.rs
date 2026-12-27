use super::*;

/// Implements the `std::error::Error` trait for `ResponseError`.
/// This allows `ResponseError` to be treated as a standard Rust error type.
impl Error for ResponseError {}

/// Converts an I/O error to a `ResponseError`.
///
/// Maps I/O errors to `Send` variant with the error message.
impl From<io::Error> for ResponseError {
    /// Converts an I/O error to a `ResponseError`.
    ///
    /// # Arguments
    ///
    /// - `io::Error` - The I/O error to convert.
    ///
    /// # Returns
    ///
    /// - `ResponseError` - The corresponding response error as `Send`.
    #[inline(always)]
    fn from(error: io::Error) -> Self {
        ResponseError::Send(error.to_string())
    }
}

/// Implements the `Display` trait for `ResponseError`.
/// This allows `ResponseError` variants to be formatted into human-readable strings.
impl Display for ResponseError {
    /// Formats the `ResponseError` variant into a human-readable string.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter used for writing the formatted string.
    ///
    /// # Returns
    ///
    /// A `fmt::Result` indicating whether the formatting was successful.
    #[inline(always)]
    fn fmt(&self, data: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFoundStream => {
                write!(data, "Not found stream")
            }
            Self::ConnectionClosed => {
                write!(data, "Connection has been closed")
            }
            Self::Terminated => {
                write!(data, "Current processing has been terminated")
            }
            Self::Send(error) => write!(data, "Send error{COLON_SPACE}{error}"),
            Self::FlushError(error) => write!(data, "Flush error{COLON_SPACE}{error}"),
            Self::Unknown => write!(data, "Unknown error"),
        }
    }
}

/// Provides a default value for `Response`.
///
/// Returns a new `Response` instance with all fields initialized to their default values.
impl Default for Response {
    /// Builds the default `Response` with all fields set to their defaults.
    #[inline(always)]
    fn default() -> Self {
        Self {
            version: HttpVersion::Http1_1,
            status_code: HttpStatus::Ok.code(),
            reason_phrase: OK.to_owned(),
            headers: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
            body: Vec::new(),
        }
    }
}

/// Inherent implementation of [`Response`].
impl Response {
    /// Sets the response reason phrase while reusing the existing string capacity.
    ///
    /// # Arguments
    ///
    /// - `impl AsRef<str>` - The reason phrase text.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn set_reason_phrase(&mut self, val: impl AsRef<str>) -> &mut Self {
        let text: &str = val.as_ref();
        if !Self::is_valid_header_value(text) {
            return self;
        }
        self.reason_phrase.clear();
        self.reason_phrase.push_str(text);
        self
    }

    /// Sets the response body while reusing the existing byte vector capacity.
    ///
    /// # Arguments
    ///
    /// - `impl AsRef<[u8]>` - The response body bytes.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn set_body(&mut self, val: impl AsRef<[u8]>) -> &mut Self {
        let bytes: &[u8] = val.as_ref();
        self.body.clear();
        self.body.extend_from_slice(bytes);
        self
    }

    /// Pushes a header with a key and value as_ref the response bytes.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - A mutable reference to the bytes where the header will be added.
    /// - `&str` - The header key as a string slice (`&str`).
    /// - `&str` - The header value as a string slice (`&str`).
    #[inline(always)]
    fn push_header(response_bytes: &mut Vec<u8>, key: &str, value: &str) {
        let key_bytes: &[u8] = key.as_bytes();
        let val_bytes: &[u8] = value.as_bytes();
        let key_len: usize = key_bytes.len();
        let val_len: usize = val_bytes.len();
        let total: usize = key_len + 1 + val_len + 2;
        let base: usize = response_bytes.len();
        if response_bytes.capacity() - base < total {
            response_bytes.reserve(total);
        }
        // SAFETY: `response_bytes` has at least `total` spare bytes after `base`;
        // all four segments are contiguous and non-overlapping.
        unsafe {
            let mut dst: *mut u8 = response_bytes.as_mut_ptr().add(base);
            ptr::copy_nonoverlapping(key_bytes.as_ptr(), dst, key_len);
            dst = dst.add(key_len);
            dst.write(COLON_U8);
            dst = dst.add(1);
            ptr::copy_nonoverlapping(val_bytes.as_ptr(), dst, val_len);
            dst = dst.add(val_len);
            dst.write(b'\r');
            dst.add(1).write(b'\n');
            response_bytes.set_len(base + total);
        }
    }

    /// Writes a single header value into a recycled deque, reusing its first string buffer when present.
    ///
    /// # Arguments
    ///
    /// - `&mut VecDeque<String>` - Recycled value deque to reset to one element.
    /// - `&str` - Header value text to store.
    #[inline(always)]
    fn write_single_header_value(values: &mut VecDeque<String>, value: &str) {
        if values.len() == 1 {
            if values[0].as_str() != value {
                values[0].clear();
                values[0].push_str(value);
            }
        } else {
            values.truncate(1);
            if let Some(slot) = values.front_mut() {
                if slot.as_str() != value {
                    slot.clear();
                    slot.push_str(value);
                }
            } else {
                values.push_back(value.to_owned());
            }
        }
    }

    /// Appends the serialized HTTP status line into `out`.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination wire buffer.
    /// - `usize` - Response HTTP status code.
    /// - `bool` - Whether status code is `200` with reason phrase `OK`.
    #[inline(always)]
    fn write_status_line_into(&self, out: &mut Vec<u8>, status_code: usize, is_default_ok: bool) {
        let fast_status_line: Option<&[u8]> = if is_default_ok {
            match self.get_version() {
                HttpVersion::Http1_1 => Some(FAST_HTTP11_200_LINE),
                HttpVersion::Http2 => Some(FAST_HTTP2_200_LINE),
                HttpVersion::Http3 => Some(FAST_HTTP3_200_LINE),
                _ => None,
            }
        } else {
            None
        };
        if let Some(status_line) = fast_status_line {
            out.extend_from_slice(status_line);
        } else {
            let raw_version: &str = self.get_version().as_str();
            let version_str: &str = if !matches!(self.get_version(), HttpVersion::Unknown(_))
                || Self::is_valid_http_version(raw_version)
            {
                raw_version
            } else {
                HTTP_VERSION_1_1
            };
            out.extend_from_slice(version_str.as_bytes());
            out.push(b' ');
            let mut code: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            out.extend_from_slice(render_length(status_code, &mut code).as_bytes());
            out.push(b' ');
            out.extend_from_slice(self.get_reason_phrase().as_bytes());
            out.extend_from_slice(HTTP_BR.as_bytes());
        }
    }

    /// Tries to retrieve the value of a response header by its key.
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
        self.headers.get(key.as_ref()).cloned()
    }

    /// Retrieves the value of a response header by its key.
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

    /// Tries to retrieve the first value of a response header by its key.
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
        self.headers
            .get(key.as_ref())
            .and_then(|data: &VecDeque<String>| data.front().cloned())
    }

    /// Retrieves the first value of a response header by its key.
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

    /// Tries to retrieve the last value of a response header by its key.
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
        self.headers
            .get(key.as_ref())
            .and_then(|data: &VecDeque<String>| data.back().cloned())
    }

    /// Retrieves the last value of a response header by its key.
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

    /// Checks whether any response header matches `key` ignoring ASCII letter case.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key to check, requiring `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if a case-insensitively matching header exists.
    #[inline(always)]
    pub(crate) fn has_header_ignore_ascii_case<K>(&self, key: K) -> bool
    where
        K: AsRef<str>,
    {
        let needle: &str = key.as_ref();
        self.get_headers().contains_key(needle)
            || self
                .get_headers()
                .keys()
                .any(|existing: &String| existing.eq_ignore_ascii_case(needle))
    }

    /// Checks if a header exists in the response.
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
        self.get_headers().contains_key(key.as_ref())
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
        if let Some(values) = self.get_headers().get(key.as_ref()) {
            let target: &str = value.as_ref();
            values.iter().any(|data: &String| data == target)
        } else {
            false
        }
    }

    /// Gets the number of headers in the response.
    ///
    /// # Returns
    ///
    /// - `usize` - The count of unique header keys.
    #[inline(always)]
    pub fn get_headers_size(&self) -> usize {
        self.headers.len()
    }

    /// Tries to get the number of values for a specific header key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key to count, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - The count of values for the header.
    #[inline(always)]
    pub fn try_get_header_size<K>(&self, key: K) -> Option<usize>
    where
        K: AsRef<str>,
    {
        self.headers
            .get(key.as_ref())
            .map(|data: &VecDeque<String>| data.len())
    }

    /// Gets the number of values for a specific header key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key to count, which must implement `AsRef<str>`.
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

    /// Gets the total number of header values in the response.
    ///
    /// This counts all values across all headers, so a header with multiple values
    /// will contribute more than one to the total count.
    ///
    /// # Returns
    ///
    /// - `usize` - The total count of all header values.
    #[inline(always)]
    pub fn get_headers_values_size(&self) -> usize {
        self.headers
            .values()
            .map(|data: &VecDeque<String>| data.len())
            .sum()
    }

    /// Retrieves the body content of the response as a UTF-8 encoded string.
    ///
    /// This method uses `String::from_utf8_lossy` to convert the byte slice returned by `self.get_body()` as_ref a string.
    /// If the byte slice contains invalid UTF-8 sequences, they will be replaced with the Unicode replacement character ().
    ///
    /// # Returns
    ///
    /// - `String` - The body content as a string.
    #[inline(always)]
    pub fn get_body_string(&self) -> String {
        String::from_utf8_lossy(self.get_body()).into_owned()
    }

    /// Deserializes the body content of the response as_ref a specified type `T`.
    ///
    /// This method first retrieves the body content as a byte slice using `self.get_body()`.
    /// It then attempts to deserialize the byte slice as_ref the specified type `T` using `json_from_slice`.
    ///
    /// The target type `T` is a type parameter of this method and must implement `DeserializeOwned`.
    ///
    /// # Returns
    ///
    /// - `Result<T, serde_json::Error>` - The deserialization result.
    pub fn try_get_body_json<T>(&self) -> Result<T, serde_json::Error>
    where
        T: DeserializeOwned,
    {
        from_slice(self.get_body())
    }

    /// Deserializes the body content of the response as_ref a specified type `T`.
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
    pub fn get_body_json<T>(&self) -> T
    where
        T: DeserializeOwned,
    {
        self.try_get_body_json().unwrap()
    }

    /// Validates whether a response header name is a non-empty RFC 9110 token.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header key to inspect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if every byte is a valid HTTP token character.
    #[inline(always)]
    fn is_valid_header_name(key: &str) -> bool {
        let bytes: &[u8] = key.as_bytes();
        let len: usize = bytes.len();
        if len == 0 {
            return false;
        }
        let mut idx: usize = 0;
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vla: uint8x16_t = vdupq_n_u8(b'a');
                let vlz: uint8x16_t = vdupq_n_u8(b'z');
                let vua: uint8x16_t = vdupq_n_u8(b'A');
                let vuz: uint8x16_t = vdupq_n_u8(b'Z');
                let v0: uint8x16_t = vdupq_n_u8(b'0');
                let v9: uint8x16_t = vdupq_n_u8(b'9');
                let vdash: uint8x16_t = vdupq_n_u8(b'-');
                let vunder: uint8x16_t = vdupq_n_u8(b'_');
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                    let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                    let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                    let is_sep: uint8x16_t =
                        vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder));
                    let ok: uint8x16_t =
                        vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_sep));
                    if vminvq_u8(ok) == 0 {
                        break;
                    }
                    idx += 16;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
                let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
                let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
                let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
                let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
                let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
                let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
                let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let is_lower: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                    let is_upper: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                    let is_digit: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                    let is_sep: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                    let ok: __m128i = _mm_or_si128(
                        _mm_or_si128(is_lower, is_upper),
                        _mm_or_si128(is_digit, is_sep),
                    );
                    if _mm_movemask_epi8(ok) != 0xFFFF {
                        break;
                    }
                    idx += 16;
                }
            }
        }
        while idx + 4 <= len {
            let ok: bool = HTTP_HEADER_TOKEN_TABLE[bytes[idx] as usize]
                & HTTP_HEADER_TOKEN_TABLE[bytes[idx + 1] as usize]
                & HTTP_HEADER_TOKEN_TABLE[bytes[idx + 2] as usize]
                & HTTP_HEADER_TOKEN_TABLE[bytes[idx + 3] as usize];
            if !ok {
                return false;
            }
            idx += 4;
        }
        while idx < len {
            if !HTTP_HEADER_TOKEN_TABLE[bytes[idx] as usize] {
                return false;
            }
            idx += 1;
        }
        true
    }

    /// Validates whether a response header value or reason phrase contains no control bytes.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header value or reason phrase to inspect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if every byte is allowed inside an HTTP field value.
    #[inline(always)]
    fn is_valid_header_value(value: &str) -> bool {
        let bytes: &[u8] = value.as_bytes();
        let len: usize = bytes.len();
        if len < 8 {
            return bytes
                .iter()
                .all(|byte: &u8| HTTP_HEADER_VALUE_VALID_TABLE[*byte as usize]);
        }
        validate_header_value_swar(bytes).is_some()
    }

    /// Validates whether an HTTP version token contains no whitespace or control bytes.
    ///
    /// # Arguments
    ///
    /// - `&str` - The HTTP version text to inspect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the version token is safe to emit on the status line.
    #[inline(always)]
    fn is_valid_http_version(version: &str) -> bool {
        !version.is_empty()
            && version
                .bytes()
                .all(|byte: u8| byte > SPACE_U8 && byte < HTTP_HEADER_DELETE)
    }

    /// Determines whether the header should be skipped during setting.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header key to inspect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the header is invalid or framing-controlled, `false` otherwise.
    #[inline(always)]
    fn should_skip_header(&self, key: &str) -> bool {
        !Self::is_valid_header_name(key)
            || (key.len() == CONTENT_LENGTH.len() && key.eq_ignore_ascii_case(CONTENT_LENGTH))
    }

    /// Sets a header in the response, replacing any existing values.
    ///
    /// This function replaces all existing values for a header with a single new value.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key, which must implement `AsRef<str>`.
    /// - `V` - The header value, which must implement `AsRef<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    fn set_header_without_check<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let key: &str = key.as_ref();
        let value: &str = value.as_ref();
        let headers: &mut ResponseHeaders = self.get_mut_headers();
        if !headers.is_empty()
            && let Some(existing) = headers.get_mut(key)
        {
            Self::write_single_header_value(existing, value);
            return self;
        }
        let (mut name, mut values): (String, VecDeque<String>) =
            take_header_entry().unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)));
        name.clear();
        name.push_str(key);
        Self::write_single_header_value(&mut values, value);
        headers.insert(name, values);
        self
    }

    /// Sets a header in the response, replacing any existing values.
    ///
    /// This function replaces all existing values for a header with a single new value.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key, which must implement `AsRef<str>`.
    /// - `V` - The header value, which must implement `AsRef<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn set_header<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let key: &str = key.as_ref();
        let value: &str = value.as_ref();
        if self.should_skip_header(key) || !Self::is_valid_header_value(value) {
            return self;
        }
        self.set_header_without_check(key, value)
    }

    /// Sets multiple response headers in one batched thread-local pool borrow.
    ///
    /// Applies the exact same validation as [`Response::set_header`] while amortizing
    /// pool access and skipping duplicate probes when `self.headers` starts empty.
    ///
    /// # Arguments
    ///
    /// - `&[(K, V)]` - Slice of `(key, value)` header pairs to set.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline]
    pub fn set_headers_batch<K, V>(&mut self, pairs: &[(K, V)]) -> &mut Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        if pairs.is_empty() {
            return self;
        }
        let headers: &mut ResponseHeaders = self.get_mut_headers();
        let was_empty: bool = headers.is_empty();
        if was_empty {
            headers.reserve(pairs.len());
        }
        HEADER_ENTRY_POOL.with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| {
            let mut pool: RefMut<'_, Vec<(String, VecDeque<String>)>> = pool.borrow_mut();
            for (raw_key, raw_value) in pairs {
                let key: &str = raw_key.as_ref();
                let value: &str = raw_value.as_ref();
                if !Self::is_valid_header_name(key)
                    || (key.len() == CONTENT_LENGTH.len()
                        && key.eq_ignore_ascii_case(CONTENT_LENGTH))
                    || !Self::is_valid_header_value(value)
                {
                    continue;
                }
                if !was_empty && let Some(existing) = headers.get_mut(key) {
                    Self::write_single_header_value(existing, value);
                    continue;
                }
                let key_bytes: &[u8] = key.as_bytes();
                let mut matched_key: bool = false;
                let (mut name, mut values): (String, VecDeque<String>) = if let Some(pos) = pool
                    .iter()
                    .rposition(|entry: &(String, VecDeque<String>)| entry.0.as_bytes() == key_bytes)
                {
                    matched_key = true;
                    pool.swap_remove(pos)
                } else {
                    pool.pop()
                        .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)))
                };
                if !matched_key {
                    name.clear();
                    name.push_str(key);
                }
                Self::write_single_header_value(&mut values, value);
                headers.insert(name, values);
            }
        });
        self
    }

    /// Adds a header to the response.
    ///
    /// This function appends a value to the response headers.
    /// If the header already exists, the new value will be added to the existing values.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key, which must implement `AsRef<str>`.
    /// - `V` - The header value, which must implement `AsRef<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn add_header<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let key_ref: &str = key.as_ref();
        let value_ref: &str = value.as_ref();
        if self.should_skip_header(key_ref) || !Self::is_valid_header_value(value_ref) {
            return self;
        }
        if let Some(existing) = self.get_mut_headers().get_mut(key_ref) {
            existing.push_back(value_ref.to_owned());
            return self;
        }
        let (mut name, mut values): (String, VecDeque<String>) =
            take_header_entry().unwrap_or_else(|| (String::new(), VecDeque::new()));
        name.clear();
        name.push_str(key_ref);
        while values.len() > 1 {
            values.pop_back();
        }
        if let Some(slot) = values.front_mut() {
            slot.clear();
            slot.push_str(value_ref);
        } else {
            values.push_back(value_ref.to_owned());
        }
        self.get_mut_headers().insert(name, values);
        self
    }

    /// Removes a header from the response.
    ///
    /// This function removes all values for the specified header key.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key to remove, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn remove_header<K>(&mut self, key: K) -> &mut Self
    where
        K: AsRef<str>,
    {
        if let Some(entry) = self.get_mut_headers().remove_entry(key.as_ref()) {
            return_header_entries([entry]);
        }
        self
    }

    /// Removes a specific value from a header in the response.
    ///
    /// This function removes only the specified value from the header.
    /// If the header has multiple values, only the matching value is removed.
    /// If this was the last value for the header, the entire header is removed.
    ///
    /// # Arguments
    ///
    /// - `K` - The header key, which must implement `AsRef<str>`.
    /// - `V` - The value to remove, which must implement `AsRef<String>`.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn remove_header_value<K, V>(&mut self, key: K, value: V) -> &mut Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let key_ref: &str = key.as_ref();
        let value_ref: &str = value.as_ref();
        let should_remove: bool = if let Some(values) = self.get_mut_headers().get_mut(key_ref) {
            values.retain(|data: &String| data != value_ref);
            values.is_empty()
        } else {
            false
        };
        if should_remove {
            return_header_entries(self.get_mut_headers().remove_entry(key_ref));
        }
        self
    }

    /// Clears all headers from the response.
    ///
    /// This function removes all headers, leaving the headers map empty.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn clear_headers(&mut self) -> &mut Self {
        self.recycle_headers();
        self
    }

    /// Resets the response to its default state while retaining allocated capacity.
    ///
    /// This keeps the header map and body allocations so persistent
    /// (keep-alive) connections avoid repeated allocation per request.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - A mutable reference to self for chaining.
    #[inline(always)]
    pub fn reset(&mut self) -> &mut Self {
        if !self.get_version().is_http1_1() {
            self.set_version(HttpVersion::Http1_1);
        }
        self.set_status_code(HttpStatus::Ok.code());
        let stored: &mut String = self.get_mut_reason_phrase();
        if stored.as_str() != OK {
            stored.clear();
            stored.push_str(OK);
        }
        if !self.get_headers().is_empty() {
            self.recycle_headers();
        }
        self.get_mut_body().clear();
        self
    }

    /// Hands the header entries to the pool and empties the header map.
    ///
    /// The map ends up empty, exactly as clearing it would, but the name and
    /// the value buffers of every header survive in the pool. The next
    /// response reuses them instead of allocating new ones.
    ///
    /// # Returns
    ///
    /// - `()` - The headers have been recycled.
    fn recycle_headers(&mut self) {
        let headers: &mut ResponseHeaders = self.get_mut_headers();
        if headers.is_empty() {
            return;
        }
        return_header_entries(headers.drain());
    }

    /// Tries to parse cookies from the `Set-Cookie` header.
    ///
    /// This method retrieves the last `Set-Cookie` header value and parses it
    /// into a collection of key-value pairs representing the cookies.
    ///
    /// # Returns
    ///
    /// - `Option<HashMapXxHash3_64<String, String>>` - The parsed cookies if the `Set-Cookie` header exists, otherwise `None`.
    #[inline(always)]
    pub fn try_get_cookies(&self) -> Option<HashMapXxHash3_64<String, String>> {
        let mut cookies: HashMapXxHash3_64<String, String> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut found_header: bool = false;
        for (name, values) in self.get_headers() {
            if !name.eq_ignore_ascii_case(SET_COOKIE) {
                continue;
            }
            cookies.reserve(values.len());
            for header_value in values {
                found_header = true;
                let bytes: &[u8] = header_value.as_bytes();
                let first_end: usize = find_byte_swar(bytes, SEMICOLON_U8).unwrap_or(bytes.len());
                if let Some(eq_idx) = find_byte_swar(&bytes[..first_end], EQUAL_U8) {
                    let cookie_name: &str = trim_cookie_slice(&header_value[..eq_idx]);
                    if is_cookie_name_valid(cookie_name) {
                        let cookie_val: &str =
                            trim_cookie_slice(&header_value[eq_idx + 1..first_end]);
                        if !has_control_byte(cookie_val.as_bytes()) {
                            cookies.insert(cookie_name.to_owned(), cookie_val.to_owned());
                        }
                    }
                }
            }
        }
        found_header.then_some(cookies)
    }

    /// Parses cookies from the `Set-Cookie` headers.
    ///
    /// This method retrieves all `Set-Cookie` header values and parses each one
    /// into a collection of key-value pairs representing the cookies.
    ///
    /// # Returns
    ///
    /// - `HashMapXxHash3_64<String, String>` - The parsed cookies.
    ///
    /// # Panics
    ///
    /// This function will panic if the `Set-Cookie` header is not found.
    #[inline(always)]
    pub fn get_cookies(&self) -> HashMapXxHash3_64<String, String> {
        self.try_get_cookies().unwrap()
    }

    /// Tries to get a cookie value by its key from `Set-Cookie` headers.
    ///
    /// This method parses the cookies from all `Set-Cookie` headers,
    /// then attempts to retrieve the value for the specified key.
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
        let key_ref: &str = key.as_ref();
        if key_ref.is_empty() || !is_cookie_name_valid(key_ref) {
            return None;
        }
        let mut found: Option<&str> = None;
        for (name, values) in self.get_headers() {
            if !name.eq_ignore_ascii_case(SET_COOKIE) {
                continue;
            }
            for header_value in values {
                let bytes: &[u8] = header_value.as_bytes();
                let first_end: usize = find_byte_swar(bytes, SEMICOLON_U8).unwrap_or(bytes.len());
                if let Some(eq_idx) = find_byte_swar(&bytes[..first_end], EQUAL_U8) {
                    let cookie_name: &str = trim_cookie_slice(&header_value[..eq_idx]);
                    if cookie_name == key_ref {
                        let val: &str = trim_cookie_slice(&header_value[eq_idx + 1..first_end]);
                        if !has_control_byte(val.as_bytes()) {
                            found = Some(val);
                        }
                    }
                }
            }
        }
        found.map(str::to_owned)
    }

    /// Gets a cookie value by its key from `Set-Cookie` headers.
    ///
    /// This method parses the cookies from all `Set-Cookie` headers,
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
    /// This function will panic if the `Set-Cookie` header is not found
    /// or the cookie key does not exist.
    #[inline(always)]
    pub fn get_cookie<K>(&self, key: K) -> String
    where
        K: AsRef<str>,
    {
        self.try_get_cookie(key).unwrap()
    }

    /// Removes framing fields before a header-only response is serialized.
    #[cold]
    fn clear_framing_headers(&mut self) {
        self.get_mut_headers()
            .retain(|name: &String, _: &mut VecDeque<String>| {
                !name.eq_ignore_ascii_case(CONTENT_LENGTH)
                    && !name.eq_ignore_ascii_case(TRANSFER_ENCODING)
            });
    }

    /// Builds the full HTTP response as a byte vector.
    ///
    /// This method constructs the complete HTTP response, including the status line,
    /// headers, and body. It handles content encoding, content type, connection
    /// management, and content length.
    /// Informational, 204, 205, and 304 responses never serialize the body.
    /// A 205 response declares a zero length; the other bodyless statuses
    /// omit framing headers. For 304, the body cannot establish the length
    /// of the selected representation.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - The complete HTTP response bytes.
    #[inline]
    pub fn build(&mut self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        Self::build_wire_into::<true, true>(self, &mut out);
        out
    }

    /// Appends a canonical `200 OK` response with default headers and empty custom header map into `out`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Pre-rendered status line and `content-length:` prefix bytes.
    /// - `&[u8]` - Pre-rendered decimal ASCII digits of `body.len()`.
    /// - `&mut Vec<u8>` - Destination wire buffer.
    #[inline(always)]
    fn write_fast_default_200_into(&self, prefix: &[u8], digits_bytes: &[u8], out: &mut Vec<u8>) {
        let body_slice: &[u8] = self.get_body().as_slice();
        let body_len: usize = body_slice.len();
        let total_size: usize =
            prefix.len() + digits_bytes.len() + FAST_DEFAULT_HEADERS_SUFFIX.len() + body_len;
        let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total_size);
        // SAFETY: `writer` reserved exact `total_size` bytes matching the sum of all writes.
        unsafe {
            writer.write_bytes_unchecked(prefix);
            writer.write_bytes_unchecked(digits_bytes);
            writer.write_bytes_unchecked(FAST_DEFAULT_HEADERS_SUFFIX);
            writer.write_bytes_unchecked(body_slice);
        }
        let _: usize = writer.finish();
    }

    /// Writes a canonical HTTP/1.1 `200 OK` default response directly into a caller-owned stack buffer.
    ///
    /// Returns `Some(written)` when the response fits inside `dst` with empty custom headers,
    /// avoiding heap allocation and thread-local write-buffer pool churn.
    ///
    /// # Arguments
    ///
    /// - `&mut [MaybeUninit<u8>]` - Uninitialized destination stack buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Total serialized wire byte count written into `dst`, or `None`.
    #[inline(always)]
    pub(crate) fn try_write_fast_http11_200_into_slice(
        &self,
        dst: &mut [MaybeUninit<u8>],
    ) -> Option<usize> {
        if !self.get_headers().is_empty()
            || self.get_status_code() != HttpStatus::Ok.code()
            || self.get_reason_phrase().as_str() != OK
            || !self.get_version().is_http1_1()
        {
            return None;
        }
        let body_slice: &[u8] = self.get_body().as_slice();
        let body_len: usize = body_slice.len();
        let mut digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
        let digits_bytes: &[u8] = render_length(body_len, &mut digits).as_bytes();
        let prefix_len: usize = FAST_HTTP11_200_CL_PREFIX.len();
        let digits_len: usize = digits_bytes.len();
        let suffix_len: usize = FAST_DEFAULT_HEADERS_SUFFIX.len();
        let total_size: usize = prefix_len + digits_len + suffix_len + body_len;
        if total_size > dst.len() {
            return None;
        }
        // SAFETY: `total_size <= dst.len()`; all four source slices are non-overlapping with `dst`.
        unsafe {
            let mut out_ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
            ptr::copy_nonoverlapping(FAST_HTTP11_200_CL_PREFIX.as_ptr(), out_ptr, prefix_len);
            out_ptr = out_ptr.add(prefix_len);
            ptr::copy_nonoverlapping(digits_bytes.as_ptr(), out_ptr, digits_len);
            out_ptr = out_ptr.add(digits_len);
            ptr::copy_nonoverlapping(FAST_DEFAULT_HEADERS_SUFFIX.as_ptr(), out_ptr, suffix_len);
            out_ptr = out_ptr.add(suffix_len);
            ptr::copy_nonoverlapping(body_slice.as_ptr(), out_ptr, body_len);
        }
        Some(total_size)
    }

    /// Appends only the HTTP head into `out` when the body can be transmitted directly via vectored I/O.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination head buffer.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the head was written and `self.get_body()` should follow uncompressed.
    #[inline(always)]
    pub(crate) fn try_build_head_for_vectored(&mut self, out: &mut Vec<u8>) -> bool {
        let status_code: usize = self.get_status_code();
        let is_bodyless: bool = (100..=199).contains(&status_code)
            || status_code == HttpStatus::NoContent.code()
            || status_code == HttpStatus::ResetContent.code()
            || status_code == HttpStatus::NotModified.code();
        if is_bodyless {
            return false;
        }
        if self.get_headers().is_empty()
            && status_code == HttpStatus::Ok.code()
            && self.get_reason_phrase().as_str() == OK
            && *self.get_version() == HttpVersion::Http1_1
        {
            let mut digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            let digits_bytes: &[u8] = render_length(self.get_body().len(), &mut digits).as_bytes();
            let head_size: usize = FAST_HTTP11_200_CL_PREFIX.len()
                + digits_bytes.len()
                + FAST_DEFAULT_HEADERS_SUFFIX.len();
            let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, head_size);
            // SAFETY: `writer` reserved exact `head_size` bytes matching the three writes below.
            unsafe {
                writer.write_bytes_unchecked(FAST_HTTP11_200_CL_PREFIX);
                writer.write_bytes_unchecked(digits_bytes);
                writer.write_bytes_unchecked(FAST_DEFAULT_HEADERS_SUFFIX);
            }
            let _: usize = writer.finish();
            return true;
        }
        if self.has_header_ignore_ascii_case(CONTENT_ENCODING) {
            return false;
        }
        self.build_head_into(out);
        true
    }

    /// Appends the full HTTP response wire bytes directly into `out`.
    ///
    /// Unlike [`Response::build`], this avoids allocating a new byte vector and
    /// skips mutating default framing headers back into `self.headers`, making
    /// repeated keep-alive serialization zero-allocation when `out` is reused.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination byte buffer to append wire bytes to.
    #[inline(always)]
    pub fn build_into(&mut self, out: &mut Vec<u8>) {
        if self.get_headers().is_empty()
            && self.get_status_code() == HttpStatus::Ok.code()
            && self.get_reason_phrase().as_str() == OK
        {
            let fast_prefix: Option<&[u8]> = match self.get_version() {
                HttpVersion::Http1_1 => Some(FAST_HTTP11_200_CL_PREFIX),
                HttpVersion::Http2 => Some(FAST_HTTP2_200_CL_PREFIX),
                HttpVersion::Http3 => Some(FAST_HTTP3_200_CL_PREFIX),
                _ => None,
            };
            if let Some(prefix) = fast_prefix {
                let mut digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
                let digits_bytes: &[u8] =
                    render_length(self.get_body().len(), &mut digits).as_bytes();
                self.write_fast_default_200_into(prefix, digits_bytes, out);
                return;
            }
        }
        Self::build_wire_into::<true, false>(self, out);
    }

    /// Builds an HTTP response to `HEAD` without serializing or compressing its body.
    ///
    /// Set the body to the matching `GET` representation if its length is known.
    /// An empty buffer, an event stream, or a body that would be compressed does
    /// not establish that length, so the generated response omits it.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - The status line and headers ending at the header terminator.
    #[must_use]
    pub fn build_head(&mut self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        Self::build_wire_into::<false, true>(self, &mut out);
        out
    }

    /// Appends the header-only `HEAD` response wire bytes directly into `out`.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination byte buffer to append wire bytes to.
    #[inline]
    pub fn build_head_into(&mut self, out: &mut Vec<u8>) {
        Self::build_wire_into::<false, false>(self, out);
    }

    /// Serializes either a full response or the header-only response to `HEAD` into `out`.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination wire buffer.
    fn build_wire_into<const INCLUDE_BODY: bool, const POPULATE_HEADERS: bool>(
        &mut self,
        out: &mut Vec<u8>,
    ) {
        let status_code: usize = self.get_status_code();
        let is_default_ok: bool =
            status_code == HttpStatus::Ok.code() && self.get_reason_phrase().as_str() == OK;
        if !is_default_ok
            && (self.get_reason_phrase().is_empty()
                || self.get_reason_phrase().as_str() == OK
                || !Self::is_valid_header_value(self.get_reason_phrase()))
        {
            // The phrase is written into the existing buffer rather than
            // replaced, so a response that announces the same status over and
            // over stops allocating for it.
            let phrase: &'static str = HttpStatus::phrase_ref(status_code);
            let stored: &mut String = self.get_mut_reason_phrase();
            stored.clear();
            stored.push_str(phrase);
        }
        if INCLUDE_BODY
            && self.get_headers().is_empty()
            && status_code >= HttpStatus::Ok.code()
            && status_code != HttpStatus::NoContent.code()
            && status_code != HttpStatus::ResetContent.code()
            && status_code != HttpStatus::NotModified.code()
        {
            let body_slice: &[u8] = self.get_body().as_slice();
            let body_len: usize = body_slice.len();
            let mut digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            let rendered_len: &str = render_length(body_len, &mut digits);
            let fast_prefix: Option<&[u8]> = if is_default_ok {
                match self.get_version() {
                    HttpVersion::Http1_1 => Some(FAST_HTTP11_200_CL_PREFIX),
                    HttpVersion::Http2 => Some(FAST_HTTP2_200_CL_PREFIX),
                    HttpVersion::Http3 => Some(FAST_HTTP3_200_CL_PREFIX),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(prefix) = fast_prefix {
                self.write_fast_default_200_into(prefix, rendered_len.as_bytes(), out);
            } else {
                let raw_version: &str = self.get_version().as_str();
                let version_str: &str = if !matches!(self.get_version(), HttpVersion::Unknown(_))
                    || Self::is_valid_http_version(raw_version)
                {
                    raw_version
                } else {
                    HTTP_VERSION_1_1
                };
                let phrase_str: &str = self.get_reason_phrase().as_str();
                let mut code_digits: [MaybeUninit<u8>; B_20] =
                    [const { MaybeUninit::uninit() }; B_20];
                let rendered_code: &str = render_length(status_code, &mut code_digits);
                let total_size: usize = version_str.len()
                    + 1
                    + rendered_code.len()
                    + 1
                    + phrase_str.len()
                    + FAST_CL_PREFIX.len()
                    + rendered_len.len()
                    + FAST_DEFAULT_HEADERS_SUFFIX.len()
                    + body_len;
                let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total_size);
                // SAFETY: `writer` reserved exact `total_size` bytes matching every write below.
                unsafe {
                    writer.write_bytes_unchecked(version_str.as_bytes());
                    writer.write_byte_unchecked(b' ');
                    writer.write_bytes_unchecked(rendered_code.as_bytes());
                    writer.write_byte_unchecked(b' ');
                    writer.write_bytes_unchecked(phrase_str.as_bytes());
                    writer.write_bytes_unchecked(FAST_CL_PREFIX);
                    writer.write_bytes_unchecked(rendered_len.as_bytes());
                    writer.write_bytes_unchecked(FAST_DEFAULT_HEADERS_SUFFIX);
                    writer.write_bytes_unchecked(body_slice);
                }
                let _: usize = writer.finish();
            }
            if POPULATE_HEADERS {
                let content_type: &str = default_content_type();
                self.populate_default_headers_batch(content_type, rendered_len);
            }
            return;
        }
        let is_bodyless: bool = (100..=199).contains(&status_code)
            || status_code == HttpStatus::NoContent.code()
            || status_code == HttpStatus::ResetContent.code()
            || status_code == HttpStatus::NotModified.code();
        if INCLUDE_BODY && !is_bodyless {
            let mut has_connection: bool = false;
            let mut has_content_type: bool = false;
            let mut is_event_stream: bool = false;
            let mut has_transfer_encoding: bool = false;
            let mut compress_type: Option<Compress> = None;
            let mut saw_content_length: bool = false;
            let mut has_non_canonical_cl: bool = false;
            let mut headers_wire_len: usize = 0;
            let mut inline_headers: [MaybeUninit<(&[u8], &[u8])>; RESPONSE_INLINE_HEADER_CAP] =
                [const { MaybeUninit::uninit() }; RESPONSE_INLINE_HEADER_CAP];
            let mut inline_len: usize = 0;
            let mut overflow_headers: Vec<(&[u8], &[u8])> = Vec::new();
            for (name, values) in self.get_headers() {
                let name_len: usize = name.len();
                if name_len == CONTENT_LENGTH.len() && name.eq_ignore_ascii_case(CONTENT_LENGTH) {
                    saw_content_length = true;
                    if name != CONTENT_LENGTH {
                        has_non_canonical_cl = true;
                    }
                    continue;
                }
                if values.is_empty() {
                    continue;
                }
                let known_valid: bool = match name_len {
                    10 if name.eq_ignore_ascii_case(CONNECTION) => {
                        has_connection = true;
                        true
                    }
                    12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => {
                        has_content_type = true;
                        let value: &String = &values[values.len() - 1];
                        is_event_stream = value.len() >= TEXT_EVENT_STREAM.len()
                            && value
                                .split(SEMICOLON)
                                .next()
                                .unwrap_or(EMPTY_STR)
                                .trim()
                                .eq_ignore_ascii_case(TEXT_EVENT_STREAM);
                        true
                    }
                    16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                        compress_type = values
                            .back()
                            .map(|value: &String| value.parse::<Compress>().unwrap_or_default());
                        true
                    }
                    17 if name.eq_ignore_ascii_case(TRANSFER_ENCODING) => {
                        has_transfer_encoding = true;
                        true
                    }
                    _ => false,
                };
                if !known_valid && !Self::is_valid_header_name(name) {
                    continue;
                }
                let name_bytes: &[u8] = name.as_bytes();
                for header_value in values.iter() {
                    if Self::is_valid_header_value(header_value) {
                        headers_wire_len += name_len + 1 + header_value.len() + HTTP_BR.len();
                        let pair: (&[u8], &[u8]) = (name_bytes, header_value.as_bytes());
                        if inline_len < RESPONSE_INLINE_HEADER_CAP {
                            inline_headers[inline_len].write(pair);
                            inline_len += 1;
                        } else {
                            overflow_headers.push(pair);
                        }
                    }
                }
            }
            if saw_content_length && is_event_stream && !has_transfer_encoding {
                for (name, values) in self.get_headers() {
                    if name.len() == CONTENT_LENGTH.len()
                        && name.eq_ignore_ascii_case(CONTENT_LENGTH)
                    {
                        let name_bytes: &[u8] = name.as_bytes();
                        for header_value in values.iter() {
                            if Self::is_valid_header_value(header_value) {
                                headers_wire_len +=
                                    name.len() + 1 + header_value.len() + HTTP_BR.len();
                                let pair: (&[u8], &[u8]) = (name_bytes, header_value.as_bytes());
                                if inline_len < RESPONSE_INLINE_HEADER_CAP {
                                    inline_headers[inline_len].write(pair);
                                    inline_len += 1;
                                } else {
                                    overflow_headers.push(pair);
                                }
                            }
                        }
                    }
                }
            }
            let mut compressed_body: Option<Vec<u8>> = None;
            if let Some(encoding) = compress_type
                && !encoding.is_unknown()
            {
                let mut buf: Vec<u8> = take_compress_buffer();
                let _: bool = encoding.encode_into(self.get_body(), &mut buf);
                compressed_body = Some(buf);
            }
            let body_len: usize = compressed_body
                .as_ref()
                .map_or_else(|| self.get_body().len(), Vec::len);
            let body: &[u8] = compressed_body
                .as_deref()
                .unwrap_or_else(|| self.get_body().as_slice());
            let emit_cl: bool = !has_transfer_encoding && !is_event_stream;
            let mut cl_digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            let rendered_cl_str: &str = if emit_cl {
                if body_len == 0 {
                    ZERO_STR
                } else {
                    render_length(body_len, &mut cl_digits)
                }
            } else {
                EMPTY_STR
            };
            let rendered_cl: &[u8] = rendered_cl_str.as_bytes();
            let fast_status_line: Option<&[u8]> = if is_default_ok {
                match self.get_version() {
                    HttpVersion::Http1_1 => Some(FAST_HTTP11_200_LINE),
                    HttpVersion::Http2 => Some(FAST_HTTP2_200_LINE),
                    HttpVersion::Http3 => Some(FAST_HTTP3_200_LINE),
                    _ => None,
                }
            } else {
                None
            };
            let mut status_code_digits: [MaybeUninit<u8>; B_20] =
                [const { MaybeUninit::uninit() }; B_20];
            let (status_ver, status_code_bytes, status_phrase, status_line_len): (
                &[u8],
                &[u8],
                &[u8],
                usize,
            ) = if let Some(line) = fast_status_line {
                (&[], &[], &[], line.len())
            } else {
                let raw_version: &str = self.get_version().as_str();
                let version_str: &str = if !matches!(self.get_version(), HttpVersion::Unknown(_))
                    || Self::is_valid_http_version(raw_version)
                {
                    raw_version
                } else {
                    HTTP_VERSION_1_1
                };
                let code_bytes: &[u8] =
                    render_length(status_code, &mut status_code_digits).as_bytes();
                let phrase_bytes: &[u8] = self.get_reason_phrase().as_bytes();
                (
                    version_str.as_bytes(),
                    code_bytes,
                    phrase_bytes,
                    version_str.len()
                        + 1
                        + code_bytes.len()
                        + 1
                        + phrase_bytes.len()
                        + HTTP_BR.len(),
                )
            };
            let mut total_size: usize =
                status_line_len + headers_wire_len + HTTP_BR.len() + body_len;
            if emit_cl {
                total_size += if body_len == 0 {
                    FAST_CONTENT_LENGTH_ZERO_LINE.len()
                } else {
                    FAST_CONTENT_LENGTH_PREFIX.len() + rendered_cl.len() + HTTP_BR.len()
                };
            }
            if !has_connection {
                total_size += FAST_CONNECTION_KEEP_ALIVE_LINE.len();
            }
            if !has_content_type {
                total_size += FAST_DEFAULT_CONTENT_TYPE_LINE.len();
            }
            let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total_size);
            // SAFETY: `writer` reserved exact `total_size` bytes matching the sum of every write below.
            unsafe {
                if let Some(line) = fast_status_line {
                    writer.write_bytes_unchecked(line);
                } else {
                    writer.write_bytes_unchecked(status_ver);
                    writer.write_byte_unchecked(b' ');
                    writer.write_bytes_unchecked(status_code_bytes);
                    writer.write_byte_unchecked(b' ');
                    writer.write_bytes_unchecked(status_phrase);
                    writer.write_byte_unchecked(b'\r');
                    writer.write_byte_unchecked(b'\n');
                }
                if emit_cl {
                    if body_len == 0 {
                        writer.write_bytes_unchecked(FAST_CONTENT_LENGTH_ZERO_LINE);
                    } else {
                        writer.write_bytes_unchecked(FAST_CONTENT_LENGTH_PREFIX);
                        writer.write_bytes_unchecked(rendered_cl);
                        writer.write_byte_unchecked(b'\r');
                        writer.write_byte_unchecked(b'\n');
                    }
                }
                let mut idx: usize = 0;
                while idx < inline_len {
                    let (name_bytes, val_bytes): (&[u8], &[u8]) = inline_headers[idx].assume_init();
                    writer.write_bytes_unchecked(name_bytes);
                    writer.write_byte_unchecked(COLON_U8);
                    writer.write_bytes_unchecked(val_bytes);
                    writer.write_byte_unchecked(b'\r');
                    writer.write_byte_unchecked(b'\n');
                    idx += 1;
                }
                for &(name_bytes, val_bytes) in &overflow_headers {
                    writer.write_bytes_unchecked(name_bytes);
                    writer.write_byte_unchecked(COLON_U8);
                    writer.write_bytes_unchecked(val_bytes);
                    writer.write_byte_unchecked(b'\r');
                    writer.write_byte_unchecked(b'\n');
                }
                if !has_connection {
                    writer.write_bytes_unchecked(FAST_CONNECTION_KEEP_ALIVE_LINE);
                }
                if !has_content_type {
                    writer.write_bytes_unchecked(FAST_DEFAULT_CONTENT_TYPE_LINE);
                }
                writer.write_byte_unchecked(b'\r');
                writer.write_byte_unchecked(b'\n');
                writer.write_bytes_unchecked(body);
            }
            let _: usize = writer.finish();
            if let Some(buf) = compressed_body {
                return_compress_buffer(buf);
            }
            if POPULATE_HEADERS {
                if has_transfer_encoding && saw_content_length {
                    self.get_mut_headers()
                        .retain(|name: &String, _: &mut VecDeque<String>| {
                            !name.eq_ignore_ascii_case(CONTENT_LENGTH)
                        });
                } else if emit_cl && has_non_canonical_cl {
                    self.get_mut_headers()
                        .retain(|name: &String, _: &mut VecDeque<String>| {
                            name == CONTENT_LENGTH || !name.eq_ignore_ascii_case(CONTENT_LENGTH)
                        });
                }
                let needs_default_insert: bool = !has_connection || (!has_content_type || emit_cl);
                if needs_default_insert {
                    let headers: &mut ResponseHeaders = self.get_mut_headers();
                    let default_ct: &str = default_content_type();
                    let mut pending: [Option<(&str, &str)>; 3] = [None, None, None];
                    let mut pending_len: usize = 0;
                    if !has_connection {
                        pending[pending_len] = Some((CONNECTION, KEEP_ALIVE));
                        pending_len += 1;
                    }
                    if !has_content_type {
                        pending[pending_len] = Some((CONTENT_TYPE, default_ct));
                        pending_len += 1;
                    }
                    if emit_cl {
                        if let Some(existing) = headers.get_mut(CONTENT_LENGTH) {
                            Self::write_single_header_value(existing, rendered_cl_str);
                        } else {
                            pending[pending_len] = Some((CONTENT_LENGTH, rendered_cl_str));
                            pending_len += 1;
                        }
                    }
                    if pending_len > 0 {
                        HEADER_ENTRY_POOL.with(
                            |pool: &RefCell<Vec<(String, VecDeque<String>)>>| {
                                let mut pool: RefMut<'_, Vec<(String, VecDeque<String>)>> =
                                    pool.borrow_mut();
                                for (key, value) in pending.into_iter().take(pending_len).flatten()
                                {
                                    let key_bytes: &[u8] = key.as_bytes();
                                    let mut matched_key: bool = false;
                                    let (mut name, mut values): (String, VecDeque<String>) =
                                        if let Some(pos) = pool.iter().rposition(
                                            |entry: &(String, VecDeque<String>)| {
                                                entry.0.as_bytes() == key_bytes
                                            },
                                        ) {
                                            matched_key = true;
                                            pool.swap_remove(pos)
                                        } else {
                                            pool.pop().unwrap_or_else(|| {
                                                (String::new(), VecDeque::with_capacity(1))
                                            })
                                        };
                                    if !matched_key {
                                        name.clear();
                                        name.push_str(key);
                                    }
                                    Self::write_single_header_value(&mut values, value);
                                    headers.insert(name, values);
                                }
                            },
                        );
                    }
                }
            }
            return;
        }
        if !POPULATE_HEADERS {
            let mut has_connection: bool = false;
            let mut has_content_type: bool = false;
            let mut is_event_stream: bool = false;
            let mut compress_type: Option<Compress> = None;
            let mut headers_wire_len: usize = 0;
            let mut inline_headers: [MaybeUninit<(&[u8], &[u8])>; RESPONSE_INLINE_HEADER_CAP] =
                [const { MaybeUninit::uninit() }; RESPONSE_INLINE_HEADER_CAP];
            let mut inline_len: usize = 0;
            let mut overflow_headers: Vec<(&[u8], &[u8])> = Vec::new();
            for (name, values) in self.get_headers() {
                let name_len: usize = name.len();
                if (name_len == 14 && name.eq_ignore_ascii_case(CONTENT_LENGTH))
                    || (name_len == 17 && name.eq_ignore_ascii_case(TRANSFER_ENCODING))
                {
                    continue;
                }
                if values.is_empty() {
                    continue;
                }
                let known_valid: bool = match name_len {
                    10 if name.eq_ignore_ascii_case(CONNECTION) => {
                        has_connection = true;
                        true
                    }
                    12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => {
                        has_content_type = true;
                        let value: &String = &values[values.len() - 1];
                        is_event_stream = value.len() >= TEXT_EVENT_STREAM.len()
                            && value
                                .split(SEMICOLON)
                                .next()
                                .unwrap_or(EMPTY_STR)
                                .trim()
                                .eq_ignore_ascii_case(TEXT_EVENT_STREAM);
                        true
                    }
                    16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                        compress_type = values
                            .back()
                            .map(|value: &String| value.parse::<Compress>().unwrap_or_default());
                        true
                    }
                    _ => false,
                };
                if !known_valid && !Self::is_valid_header_name(name) {
                    continue;
                }
                let name_bytes: &[u8] = name.as_bytes();
                for header_value in values.iter() {
                    if Self::is_valid_header_value(header_value) {
                        headers_wire_len += name_len + 1 + header_value.len() + HTTP_BR.len();
                        let pair: (&[u8], &[u8]) = (name_bytes, header_value.as_bytes());
                        if inline_len < RESPONSE_INLINE_HEADER_CAP {
                            inline_headers[inline_len].write(pair);
                            inline_len += 1;
                        } else {
                            overflow_headers.push(pair);
                        }
                    }
                }
            }
            let emit_content_length: Option<usize> = if is_bodyless {
                (status_code == HttpStatus::ResetContent.code()).then_some(0)
            } else {
                let body_len: usize = self.get_body().len();
                (body_len != 0
                    && !is_event_stream
                    && !compress_type.is_some_and(|encoding: Compress| !encoding.is_unknown()))
                .then_some(body_len)
            };
            let fast_status_line: Option<&[u8]> = if is_default_ok {
                match self.get_version() {
                    HttpVersion::Http1_1 => Some(FAST_HTTP11_200_LINE),
                    HttpVersion::Http2 => Some(FAST_HTTP2_200_LINE),
                    HttpVersion::Http3 => Some(FAST_HTTP3_200_LINE),
                    _ => None,
                }
            } else {
                None
            };
            let mut status_code_digits: [MaybeUninit<u8>; B_20] =
                [const { MaybeUninit::uninit() }; B_20];
            let (status_ver, status_code_bytes, status_phrase, status_line_len): (
                &[u8],
                &[u8],
                &[u8],
                usize,
            ) = if let Some(line) = fast_status_line {
                (&[], &[], &[], line.len())
            } else {
                let raw_version: &str = self.get_version().as_str();
                let version_str: &str = if !matches!(self.get_version(), HttpVersion::Unknown(_))
                    || Self::is_valid_http_version(raw_version)
                {
                    raw_version
                } else {
                    HTTP_VERSION_1_1
                };
                let code_bytes: &[u8] =
                    render_length(status_code, &mut status_code_digits).as_bytes();
                let phrase_bytes: &[u8] = self.get_reason_phrase().as_bytes();
                (
                    version_str.as_bytes(),
                    code_bytes,
                    phrase_bytes,
                    version_str.len()
                        + 1
                        + code_bytes.len()
                        + 1
                        + phrase_bytes.len()
                        + HTTP_BR.len(),
                )
            };
            let mut cl_digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            let cl_bytes: &[u8] = match emit_content_length {
                Some(len) if len > 0 => render_length(len, &mut cl_digits).as_bytes(),
                _ => &[],
            };
            let mut total_size: usize = status_line_len + headers_wire_len + HTTP_BR.len();
            if !has_connection {
                total_size += FAST_CONNECTION_KEEP_ALIVE_LINE.len();
            }
            if !is_bodyless && !has_content_type {
                total_size += FAST_DEFAULT_CONTENT_TYPE_LINE.len();
            }
            if let Some(body_len) = emit_content_length {
                total_size += if body_len == 0 {
                    FAST_CONTENT_LENGTH_ZERO_LINE.len()
                } else {
                    FAST_CONTENT_LENGTH_PREFIX.len() + cl_bytes.len() + HTTP_BR.len()
                };
            }
            let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total_size);
            // SAFETY: `writer` reserved exact `total_size` bytes matching every write below.
            unsafe {
                if let Some(line) = fast_status_line {
                    writer.write_bytes_unchecked(line);
                } else {
                    writer.write_bytes_unchecked(status_ver);
                    writer.write_byte_unchecked(b' ');
                    writer.write_bytes_unchecked(status_code_bytes);
                    writer.write_byte_unchecked(b' ');
                    writer.write_bytes_unchecked(status_phrase);
                    writer.write_byte_unchecked(b'\r');
                    writer.write_byte_unchecked(b'\n');
                }
                let mut idx: usize = 0;
                while idx < inline_len {
                    let (name_bytes, val_bytes): (&[u8], &[u8]) = inline_headers[idx].assume_init();
                    writer.write_bytes_unchecked(name_bytes);
                    writer.write_byte_unchecked(COLON_U8);
                    writer.write_bytes_unchecked(val_bytes);
                    writer.write_byte_unchecked(b'\r');
                    writer.write_byte_unchecked(b'\n');
                    idx += 1;
                }
                for &(name_bytes, val_bytes) in &overflow_headers {
                    writer.write_bytes_unchecked(name_bytes);
                    writer.write_byte_unchecked(COLON_U8);
                    writer.write_bytes_unchecked(val_bytes);
                    writer.write_byte_unchecked(b'\r');
                    writer.write_byte_unchecked(b'\n');
                }
                if !has_connection {
                    writer.write_bytes_unchecked(FAST_CONNECTION_KEEP_ALIVE_LINE);
                }
                if !is_bodyless && !has_content_type {
                    writer.write_bytes_unchecked(FAST_DEFAULT_CONTENT_TYPE_LINE);
                }
                if let Some(body_len) = emit_content_length {
                    if body_len == 0 {
                        writer.write_bytes_unchecked(FAST_CONTENT_LENGTH_ZERO_LINE);
                    } else {
                        writer.write_bytes_unchecked(FAST_CONTENT_LENGTH_PREFIX);
                        writer.write_bytes_unchecked(cl_bytes);
                        writer.write_byte_unchecked(b'\r');
                        writer.write_byte_unchecked(b'\n');
                    }
                }
                writer.write_byte_unchecked(b'\r');
                writer.write_byte_unchecked(b'\n');
            }
            let _: usize = writer.finish();
            return;
        }
        let mut has_connection: bool = false;
        let mut has_content_type: bool = false;
        let mut is_event_stream: bool = false;
        let mut compress_type: Option<Compress> = None;
        let mut existing_headers_bytes: usize = 0;
        for (name, values) in self.get_headers() {
            if values.is_empty() {
                continue;
            }
            for header_value in values.iter() {
                existing_headers_bytes +=
                    name.len() + COLON.len() + header_value.len() + HTTP_BR.len();
            }
            match name.len() {
                10 if name.eq_ignore_ascii_case(CONNECTION) => {
                    has_connection = true;
                }
                12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => {
                    has_content_type = true;
                    let value: &String = &values[values.len() - 1];
                    is_event_stream = value
                        .split(SEMICOLON)
                        .next()
                        .unwrap_or(EMPTY_STR)
                        .trim()
                        .eq_ignore_ascii_case(TEXT_EVENT_STREAM);
                }
                16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                    compress_type = values
                        .back()
                        .map(|value: &String| value.parse::<Compress>().unwrap_or_default());
                }
                _ => {}
            }
        }
        if !has_connection {
            self.set_header_without_check(CONNECTION, KEEP_ALIVE);
        }
        if is_bodyless {
            self.clear_framing_headers();
            if status_code == HttpStatus::ResetContent.code() {
                self.set_header_without_check(CONTENT_LENGTH, ZERO_STR);
            }
        } else {
            if !has_content_type {
                self.set_header_without_check(CONTENT_TYPE, default_content_type());
            }
            self.clear_framing_headers();
            let body_len: usize = self.get_body().len();
            if body_len != 0
                && !is_event_stream
                && !compress_type.is_some_and(|encoding: Compress| !encoding.is_unknown())
            {
                self.set_wire_content_length(body_len);
            }
        }
        let mut extra_default_bytes: usize = 0;
        if !has_connection {
            extra_default_bytes += FAST_CONNECTION_KEEP_ALIVE_LINE.len();
        }
        if !is_bodyless && !has_content_type {
            extra_default_bytes += FAST_DEFAULT_CONTENT_TYPE_LINE.len();
        }
        if status_code == HttpStatus::ResetContent.code() {
            extra_default_bytes += FAST_CONTENT_LENGTH_PREFIX.len() + B_20 + HTTP_BR.len();
        }
        let head_size: usize = self.get_reason_phrase().len()
            + B_16
            + HTTP_BR.len()
            + existing_headers_bytes
            + extra_default_bytes;
        out.reserve(head_size);
        self.write_status_line_into(out, status_code, is_default_ok);
        for (header_key, header_values) in self.get_headers().iter() {
            if !Self::is_valid_header_name(header_key) {
                continue;
            }
            for header_value in header_values.iter() {
                if Self::is_valid_header_value(header_value) {
                    Self::push_header(out, header_key, header_value);
                }
            }
        }
        out.extend_from_slice(HTTP_BR.as_bytes());
    }

    /// Populates the three default wire headers using one thread-local pool lookup.
    ///
    /// # Arguments
    ///
    /// - `&str` - The default content type value.
    /// - `&str` - The decimal body length string.
    #[inline(always)]
    fn populate_default_headers_batch(&mut self, content_type: &str, rendered_len: &str) {
        let headers: &mut ResponseHeaders = self.get_mut_headers();
        if headers.capacity() < 3 {
            headers.reserve(3);
        }
        let pairs: [(&str, &str); 3] = [
            (CONNECTION, KEEP_ALIVE),
            (CONTENT_TYPE, content_type),
            (CONTENT_LENGTH, rendered_len),
        ];
        HEADER_ENTRY_POOL.with(|pool: &RefCell<Vec<(String, VecDeque<String>)>>| {
            let mut pool: RefMut<'_, Vec<(String, VecDeque<String>)>> = pool.borrow_mut();
            for (key, value) in pairs {
                let key_bytes: &[u8] = key.as_bytes();
                let mut matched_key: bool = false;
                let (mut name, mut values): (String, VecDeque<String>) = if let Some(pos) = pool
                    .iter()
                    .rposition(|entry: &(String, VecDeque<String>)| entry.0.as_bytes() == key_bytes)
                {
                    matched_key = true;
                    pool.swap_remove(pos)
                } else {
                    pool.pop()
                        .unwrap_or_else(|| (String::new(), VecDeque::with_capacity(1)))
                };
                if !matched_key {
                    name.clear();
                    name.push_str(key);
                }
                Self::write_single_header_value(&mut values, value);
                headers.insert(name, values);
            }
        });
    }

    /// Sets the generated content length using a stack buffer.
    ///
    /// # Arguments
    ///
    /// - `usize` - The selected representation's length in bytes.
    #[inline(always)]
    fn set_wire_content_length(&mut self, body_len: usize) {
        let mut digits: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
        let rendered: &str = render_length(body_len, &mut digits);
        self.set_header_without_check(CONTENT_LENGTH, rendered);
    }
}
