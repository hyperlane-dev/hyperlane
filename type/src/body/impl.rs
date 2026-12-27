use super::*;

/// Implementation for `MultipartFormData`.
impl MultipartFormData {
    /// Reads the `boundary` parameter out of a `multipart/form-data` content type.
    ///
    /// The parameter is matched case-insensitively and accepts both a quoted and
    /// a bare value, so the clients that emit `boundary="abc"` and the clients
    /// that emit `boundary=abc` are both accepted. A parameter that carries no
    /// `=` is skipped rather than aborting the scan.
    ///
    /// # Arguments
    ///
    /// - `C` - The content type header value, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The declared boundary, or `None` when absent.
    pub fn get_boundary<C>(content_type: C) -> Option<String>
    where
        C: AsRef<str>,
    {
        let mut boundary: Option<String> = None;
        Self::for_each_header_parameter(content_type.as_ref(), |index: usize, parameter: &str| {
            if index == 0 {
                return false;
            }
            let Some((key, value)) = parameter.trim().split_once(EQUAL) else {
                return false;
            };
            if !key
                .trim()
                .eq_ignore_ascii_case(MULTIPART_BOUNDARY_PARAMETER)
            {
                return false;
            }
            let value: &str = Self::unquote(value.trim());
            if !value.is_empty() {
                boundary = Some(value.to_string());
                return true;
            }
            false
        });
        boundary
    }

    /// Visits each semicolon-delimited header parameter outside quoted strings without allocating.
    ///
    /// # Arguments
    ///
    /// - `&str` - The header value to scan for unquoted-semicolon-delimited segments.
    /// - `F` - Callback invoked with `(segment_index, segment_str)`; returning `true` stops early.
    pub(crate) fn for_each_header_parameter<F>(input: &str, mut visitor: F)
    where
        F: FnMut(usize, &str) -> bool,
    {
        let mut start: usize = 0;
        let mut index: usize = 0;
        let mut quoted: bool = false;
        let mut escaped: bool = false;
        for (offset, byte) in input.bytes().enumerate() {
            match byte {
                _ if escaped => escaped = false,
                HEADER_PARAM_BACKSLASH if quoted => escaped = true,
                HEADER_PARAM_QUOTE => quoted = !quoted,
                SEMICOLON_U8 if !quoted => {
                    if visitor(index, &input[start..offset]) {
                        return;
                    }
                    index += 1;
                    start = offset + 1;
                }
                _ => {}
            }
        }
        let _: bool = visitor(index, &input[start..]);
    }

    /// Checks whether a content type declares a `multipart/form-data` body.
    ///
    /// # Arguments
    ///
    /// - `C` - The content type header value, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the content type is `multipart/form-data`.
    pub fn is_form_data<C>(content_type: C) -> bool
    where
        C: AsRef<str>,
    {
        content_type
            .as_ref()
            .split(SEMICOLON)
            .next()
            .unwrap_or(EMPTY_STR)
            .trim()
            .eq_ignore_ascii_case(MULTIPART_FORM_DATA)
    }

    /// Strips one pair of surrounding quotes from a header parameter value.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw parameter value.
    ///
    /// # Returns
    ///
    /// - `&str` - The value without its surrounding quotes.
    fn unquote(value: &str) -> &str {
        value
            .strip_prefix(MULTIPART_PARAMETER_QUOTE)
            .and_then(|value: &str| value.strip_suffix(MULTIPART_PARAMETER_QUOTE))
            .unwrap_or(value)
    }

    /// Finds the first occurrence of a needle inside a haystack.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The bytes to search in.
    /// - `&[u8]` - The bytes to search for.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - The offset of the first occurrence, or `None` when absent.
    #[inline]
    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let needle_len: usize = needle.len();
        if needle_len > haystack.len() {
            return None;
        }
        let last_off: usize = needle_len - 1;
        let last: u8 = needle[last_off];
        let prefix: &[u8] = &needle[..last_off];
        let mut search_start: usize = last_off;
        while search_start < haystack.len() {
            let rel: usize = find_byte_swar(&haystack[search_start..], last)?;
            let end_idx: usize = search_start + rel;
            let cand: usize = end_idx - last_off;
            if &haystack[cand..end_idx] == prefix {
                return Some(cand);
            }
            search_start = end_idx + 1;
        }
        None
    }

    /// Builds the byte delimiter that marks a boundary line in the body.
    ///
    /// # Arguments
    ///
    /// - `&str` - The declared boundary, without its leading dash pair.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - The delimiter bytes, dash pair included.
    fn build_delimiter(boundary: &str) -> Vec<u8> {
        let mut delimiter: Vec<u8> = Vec::with_capacity(boundary.len() + 4);
        delimiter.extend_from_slice(MULTIPART_DELIMITER_DASH.as_bytes());
        delimiter.extend_from_slice(boundary.as_bytes());
        delimiter
    }

    /// Checks whether the bytes after a delimiter are a closing dash pair.
    ///
    /// The closing boundary writes a second dash pair right after the boundary
    /// token, optionally followed by the line break that ends the body.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The bytes that follow the delimiter.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the delimiter is closed by a dash pair.
    fn is_closing_delimiter(remainder: &[u8]) -> bool {
        let Some(after_dash) = remainder.strip_prefix(MULTIPART_DELIMITER_DASH.as_bytes()) else {
            return false;
        };
        after_dash.is_empty()
            || after_dash.starts_with(HTTP_BR.as_bytes())
            || after_dash.starts_with(MULTIPART_LINE_FEED)
    }

    /// Checks whether the bytes after a delimiter close a boundary line.
    ///
    /// A boundary line ends at a line break or at the end of the body, so the
    /// dash pair of the closing boundary is matched here rather than being part
    /// of the delimiter itself.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The bytes that follow the delimiter.
    ///
    /// # Returns
    ///
    /// - `bool` - Whether the delimiter is followed by a boundary line ending.
    fn is_boundary_tail(remainder: &[u8]) -> bool {
        remainder.starts_with(HTTP_BR.as_bytes())
            || remainder.starts_with(MULTIPART_LINE_FEED)
            || Self::is_closing_delimiter(remainder)
    }

    /// Splits a body into trimmed segments between boundary lines using a prebuilt delimiter slice.
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - The raw request body.
    /// - `&[u8]` - The boundary delimiter, dash pair included.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<&'a [u8]>>` - The body segments, or `None` when no closing delimiter is found.
    fn split_segments_with_delimiter<'a>(
        body: &'a [u8],
        delimiter: &[u8],
    ) -> Option<Vec<&'a [u8]>> {
        let delim_len: usize = delimiter.len();
        let mut segments: Vec<&[u8]> = Vec::new();
        let mut prev_content_start: Option<usize> = None;
        let mut offset: usize = 0;
        let mut closed: bool = false;
        while offset < body.len() {
            let Some(found) = Self::find_subslice(&body[offset..], delimiter) else {
                break;
            };
            let position: usize = offset + found;
            let at_line_start: bool = position == 0 || body[position - 1] == b'\n';
            let after: usize = position + delim_len;
            if at_line_start && (after == body.len() || Self::is_boundary_tail(&body[after..])) {
                if let Some(start) = prev_content_start {
                    segments.push(Self::trim_boundary_breaks(&body[start..position]));
                }
                if Self::is_closing_delimiter(&body[after..]) {
                    closed = true;
                    break;
                }
                prev_content_start = Some(after);
                offset = after;
                continue;
            }
            offset = position + 1;
        }
        closed.then_some(segments)
    }

    /// Removes the line breaks that belong to a boundary line from a segment.
    ///
    /// The break that follows the opening delimiter is stripped from the front,
    /// and the break that precedes the closing delimiter is stripped from the
    /// back: per the multipart grammar both belong to the boundary line, not to
    /// the part content.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The raw segment between two boundary lines.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - The segment without its surrounding boundary line breaks.
    fn trim_boundary_breaks(segment: &[u8]) -> &[u8] {
        let segment: &[u8] = segment
            .strip_prefix(HTTP_BR.as_bytes())
            .or_else(|| segment.strip_prefix(MULTIPART_LINE_FEED))
            .unwrap_or(segment);
        if let Some(trimmed) = segment.strip_suffix(HTTP_BR.as_bytes()) {
            return trimmed;
        }
        segment.strip_suffix(MULTIPART_LINE_FEED).unwrap_or(segment)
    }

    /// Splits a body into the raw segments carried between boundary lines.
    ///
    /// Both `CRLF` and bare `LF` line breaks are accepted, and the breaks that
    /// belong to a boundary line are not part of a segment. The final boundary
    /// must be the closing one: a body whose last boundary opens a part that is
    /// never closed is truncated, and reporting it as `None` keeps a truncated
    /// upload from passing as a complete one.
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - The raw request body.
    /// - `&str` - The declared boundary, without its leading dash pair.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<&'a [u8]>>` - The body segments, or `None` when malformed.
    fn split_segments<'a>(body: &'a [u8], boundary: &str) -> Option<Vec<&'a [u8]>> {
        let dash: &[u8] = MULTIPART_DELIMITER_DASH.as_bytes();
        let bbytes: &[u8] = boundary.as_bytes();
        let total: usize = dash.len() + bbytes.len();
        if total <= MULTIPART_STACK_DELIMITER_CAP {
            let mut stack_delim: [u8; MULTIPART_STACK_DELIMITER_CAP] =
                [0u8; MULTIPART_STACK_DELIMITER_CAP];
            stack_delim[..dash.len()].copy_from_slice(dash);
            stack_delim[dash.len()..total].copy_from_slice(bbytes);
            return Self::split_segments_with_delimiter(body, &stack_delim[..total]);
        }
        let delimiter: Vec<u8> = Self::build_delimiter(boundary);
        Self::split_segments_with_delimiter(body, &delimiter)
    }

    /// Splits a part into its header block and its content.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The raw segment of a single part.
    ///
    /// # Returns
    ///
    /// - `(&[u8], &[u8])` - The header block and the content of the part.
    fn split_part(segment: &[u8]) -> (&[u8], &[u8]) {
        let fallback: &[u8] = &segment[segment.len()..];
        if let Some(position) = Self::find_subslice(segment, HTTP_DOUBLE_BR.as_bytes()) {
            let data_start: usize = position + HTTP_DOUBLE_BR.len();
            return (&segment[..position], &segment[data_start..]);
        }
        if let Some(position) = Self::find_subslice(segment, MULTIPART_HEADER_SEPARATOR) {
            let data_start: usize = position + MULTIPART_HEADER_SEPARATOR_LEN;
            return (&segment[..position], &segment[data_start..]);
        }
        (segment, fallback)
    }

    /// Decodes the header block of a single part.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The header block of the part, terminated by a blank line.
    ///
    /// # Returns
    ///
    /// - `Option<HashMapXxHash3_64<String, String>>` - The decoded headers, or `None` when not valid text.
    fn parse_part_headers(header_block: &[u8]) -> Option<HashMapXxHash3_64<String, String>> {
        let header_text: &str = from_utf8(header_block).ok()?;
        let mut headers: HashMapXxHash3_64<String, String> =
            HashMap::with_capacity_and_hasher(2, BuildHasherDefault::default());
        for raw_line in header_text.split('\n') {
            let line: &str = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once(COLON)?;
            let key: &str = key.trim();
            if key.is_empty() {
                continue;
            }
            headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
        }
        Some(headers)
    }

    /// Reads the `name` and `filename` parameters of a part content disposition.
    ///
    /// # Arguments
    ///
    /// - `&str` - The part `Content-Disposition` header value.
    ///
    /// # Returns
    ///
    /// - `(String, String)` - The declared field name and file name.
    fn parse_part_disposition(disposition: &str) -> (String, String) {
        let mut name: String = String::new();
        let mut file_name: String = String::new();
        Self::for_each_header_parameter(disposition, |index: usize, parameter: &str| {
            if index == 0 {
                return false;
            }
            let Some((key, value)) = parameter.trim().split_once(EQUAL) else {
                return false;
            };
            let key: &str = key.trim();
            if key.eq_ignore_ascii_case(MULTIPART_NAME_PARAMETER) {
                name = Self::unquote(value.trim()).to_owned();
            } else if key.eq_ignore_ascii_case(FILENAME) {
                file_name = Self::unquote(value.trim()).to_owned();
            }
            false
        });
        (name, file_name)
    }

    /// Decodes every part of a `multipart/form-data` body.
    ///
    /// A body that carries no declared boundary, a body whose final boundary is
    /// not the closing one, and a part that declares no `name` all yield `None`.
    ///
    /// # Arguments
    ///
    /// - `B` - The raw request body, which requires the `AsRef<[u8]>` bound.
    /// - `&str` - The declared boundary, without its leading dash pair.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<BodyPart>>` - The decoded parts, or `None` when malformed.
    #[inline(always)]
    pub fn parse<B>(body: B, boundary: &str) -> Option<Vec<BodyPart>>
    where
        B: AsRef<[u8]>,
    {
        Self::parse_bytes(body.as_ref(), boundary)
    }

    /// Outlined non-generic parser decoding every part of a `multipart/form-data` byte slice.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw request body bytes.
    /// - `&str` - Declared boundary without its leading dash pair.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<BodyPart>>` - Decoded parts, or `None` when malformed.
    fn parse_bytes(body: &[u8], boundary: &str) -> Option<Vec<BodyPart>> {
        let segments: Vec<&[u8]> = Self::split_segments(body, boundary)?;
        let mut parts: Vec<BodyPart> = Vec::with_capacity(segments.len());
        for segment in segments {
            if segment.is_empty() {
                continue;
            }
            let (header_block, data) = Self::split_part(segment);
            let headers: HashMapXxHash3_64<String, String> =
                Self::parse_part_headers(header_block)?;
            let disposition: &str = headers
                .get(MULTIPART_CONTENT_DISPOSITION)
                .map(String::as_str)
                .unwrap_or(EMPTY_STR);
            let (name, file_name) = Self::parse_part_disposition(disposition);
            if name.is_empty() || parts.len() >= MULTIPART_MAX_PARTS {
                return None;
            }
            let content_type: String = headers.get(CONTENT_TYPE).cloned().unwrap_or_default();
            parts.push(BodyPart::new(
                name,
                file_name,
                content_type,
                headers,
                data.to_vec(),
            ));
        }
        Some(parts)
    }

    /// Tries to get a part by its form field name.
    ///
    /// # Arguments
    ///
    /// - `&[BodyPart]` - The decoded parts of the body.
    /// - `K` - The form field name, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<&BodyPart>` - The first part carrying that name, or `None`.
    pub fn try_get_part<K>(parts: &[BodyPart], name: K) -> Option<&BodyPart>
    where
        K: AsRef<str>,
    {
        let name: &str = name.as_ref();
        parts
            .iter()
            .find(|part: &&BodyPart| part.get_name() == name)
    }

    /// Tries to get a plain text field by its form field name.
    ///
    /// A part that uploads a file is skipped, so a file field never silently
    /// decodes as text.
    ///
    /// # Arguments
    ///
    /// - `&[BodyPart]` - The decoded parts of the body.
    /// - `K` - The form field name, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The field value, or `None` when absent or a file.
    pub fn try_get_part_text<K>(parts: &[BodyPart], name: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        let part: &BodyPart = Self::try_get_part(parts, name)?;
        if !part.get_file_name().is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(part.get_data()).into_owned())
    }

    /// Decodes an `application/x-www-form-urlencoded` body into its fields.
    ///
    /// # Arguments
    ///
    /// - `B` - The raw request body, which requires the `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// - `HashMapXxHash3_64<String, String>` - The decoded form fields.
    #[inline(always)]
    pub fn parse_url_encoded<B>(body: B) -> HashMapXxHash3_64<String, String>
    where
        B: AsRef<[u8]>,
    {
        Self::parse_url_encoded_bytes(body.as_ref())
    }

    /// Outlined non-generic decoder for `application/x-www-form-urlencoded` byte slices.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw URL-encoded form body bytes.
    ///
    /// # Returns
    ///
    /// - `HashMapXxHash3_64<String, String>` - The decoded form fields.
    fn parse_url_encoded_bytes(raw_bytes: &[u8]) -> HashMapXxHash3_64<String, String> {
        if raw_bytes.is_empty() {
            return HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        }
        let (is_ascii, has_escape, amp_count): (bool, bool, usize) =
            Self::scan_ascii_and_form_escapes(raw_bytes);
        if is_ascii {
            // SAFETY: `is_ascii` guarantees every byte is `< 0x80`, which is valid UTF-8.
            let raw_str: &str = unsafe { from_utf8_unchecked(raw_bytes) };
            let mut form: HashMapXxHash3_64<String, String> = HashMap::with_capacity_and_hasher(
                amp_count.saturating_add(1),
                BuildHasherDefault::default(),
            );
            let len: usize = raw_bytes.len();
            let mut pos: usize = 0;
            if !has_escape {
                while pos < len {
                    match find_amp_or_eq(&raw_bytes[pos..]) {
                        Some((rel, delim)) if delim == EQUAL_U8 => {
                            let eq_pos: usize = pos + rel;
                            let val_start: usize = eq_pos + 1;
                            let pair_end: usize =
                                match find_byte_swar(&raw_bytes[val_start..], AND_U8) {
                                    Some(amp_rel) => val_start + amp_rel,
                                    None => len,
                                };
                            if eq_pos > pos {
                                form.insert(
                                    raw_str[pos..eq_pos].to_owned(),
                                    raw_str[val_start..pair_end].to_owned(),
                                );
                            }
                            pos = if pair_end < len { pair_end + 1 } else { len };
                        }
                        other => {
                            let pair_end: usize = match other {
                                Some((rel, _)) => pos + rel,
                                None => len,
                            };
                            if pair_end > pos {
                                form.insert(raw_str[pos..pair_end].to_owned(), String::new());
                            }
                            pos = if pair_end < len { pair_end + 1 } else { len };
                        }
                    }
                }
                return form;
            }
            while pos < len {
                match find_amp_or_eq(&raw_bytes[pos..]) {
                    Some((rel, delim)) if delim == EQUAL_U8 => {
                        let eq_pos: usize = pos + rel;
                        let val_start: usize = eq_pos + 1;
                        let pair_end: usize = match find_byte_swar(&raw_bytes[val_start..], AND_U8)
                        {
                            Some(amp_rel) => val_start + amp_rel,
                            None => len,
                        };
                        if eq_pos > pos {
                            let key: String =
                                Self::decode_form_component_inner(&raw_str[pos..eq_pos], true);
                            form.insert(
                                key,
                                Self::decode_form_component_inner(
                                    &raw_str[val_start..pair_end],
                                    true,
                                ),
                            );
                        }
                        pos = if pair_end < len { pair_end + 1 } else { len };
                    }
                    other => {
                        let pair_end: usize = match other {
                            Some((rel, _)) => pos + rel,
                            None => len,
                        };
                        if pair_end > pos {
                            let key: String =
                                Self::decode_form_component_inner(&raw_str[pos..pair_end], true);
                            form.insert(key, String::new());
                        }
                        pos = if pair_end < len { pair_end + 1 } else { len };
                    }
                }
            }
            return form;
        }
        let decoded: Cow<'_, str> = String::from_utf8_lossy(raw_bytes);
        let estimated: usize = raw_bytes
            .iter()
            .filter(|byte: &&u8| **byte == AND_U8)
            .count()
            + 1;
        let mut form: HashMapXxHash3_64<String, String> =
            HashMap::with_capacity_and_hasher(estimated, BuildHasherDefault::default());
        for pair in decoded.split(AND) {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once(EQUAL).unwrap_or((pair, EMPTY_STR));
            let key: String = Self::decode_form_component(key);
            if key.is_empty() {
                continue;
            }
            form.insert(key, Self::decode_form_component(value));
        }
        form
    }

    /// Scans `bytes` in a single 16-byte SIMD pass (NEON/SSE2) reporting `(is_ascii, has_plus_or_percent, amp_count)`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw URL-encoded form body bytes.
    ///
    /// # Returns
    ///
    /// - `(bool, bool, usize)` - Tuple of `(is_pure_ascii, contains_plus_or_percent, ampersand_count)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn scan_ascii_and_form_escapes(bytes: &[u8]) -> (bool, bool, usize) {
        let len: usize = bytes.len();
        let mut idx: usize = 0;
        let mut has_escape: bool = false;
        let mut amp_count: usize = 0;
        #[cfg(target_arch = "aarch64")]
        {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vplus: uint8x16_t = vdupq_n_u8(URL_ENCODED_PLUS);
                let vpct: uint8x16_t = vdupq_n_u8(URL_ENCODED_PERCENT);
                let vamp: uint8x16_t = vdupq_n_u8(AND_U8);
                let mut acc_or: uint8x16_t = vdupq_n_u8(0);
                let mut acc_esc: uint8x16_t = vdupq_n_u8(0);
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    acc_or = vorrq_u8(acc_or, chunk);
                    let esc: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vplus), vceqq_u8(chunk, vpct));
                    acc_esc = vorrq_u8(acc_esc, esc);
                    let eq_amp: uint8x16_t = vceqq_u8(chunk, vamp);
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_amp), 4)),
                        0,
                    );
                    amp_count += (nibbles.count_ones() as usize) >> 2;
                    idx += 16;
                }
                if vmaxvq_u8(acc_or) >= URL_ENCODED_ASCII_HIGH_BIT {
                    return (false, true, amp_count);
                }
                if vmaxvq_u8(acc_esc) != 0 {
                    has_escape = true;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vplus: __m128i = _mm_set1_epi8(URL_ENCODED_PLUS as i8);
                let vpct: __m128i = _mm_set1_epi8(URL_ENCODED_PERCENT as i8);
                let vamp: __m128i = _mm_set1_epi8(AND_U8 as i8);
                let mut acc_or: __m128i = _mm_set1_epi8(0);
                let mut acc_esc: __m128i = _mm_set1_epi8(0);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    acc_or = _mm_or_si128(acc_or, chunk);
                    let esc: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vplus), _mm_cmpeq_epi8(chunk, vpct));
                    acc_esc = _mm_or_si128(acc_esc, esc);
                    amp_count += (_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vamp)) as u32)
                        .count_ones() as usize;
                    idx += 16;
                }
                if _mm_movemask_epi8(acc_or) != 0 {
                    return (false, true, amp_count);
                }
                if _mm_movemask_epi8(acc_esc) != 0 {
                    has_escape = true;
                }
            }
        }
        while idx < len {
            let byte: u8 = bytes[idx];
            if byte >= URL_ENCODED_ASCII_HIGH_BIT {
                return (false, true, amp_count);
            }
            if byte == URL_ENCODED_PLUS || byte == URL_ENCODED_PERCENT {
                has_escape = true;
            }
            amp_count += usize::from(byte == AND_U8);
            idx += 1;
        }
        (true, has_escape, amp_count)
    }

    /// Finds the first `+` or `%` byte in `bytes` using 16-byte SIMD (NEON/SSE2) when available.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw URL-encoded form component bytes.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Byte offset of the first `+` or `%`, or `None` if clean.
    #[inline(always)]
    fn find_form_escape_offset(bytes: &[u8]) -> Option<usize> {
        let len: usize = bytes.len();
        let mut index: usize = 0;
        #[cfg(target_arch = "aarch64")]
        {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vplus: uint8x16_t = vdupq_n_u8(URL_ENCODED_PLUS);
                let vpct: uint8x16_t = vdupq_n_u8(URL_ENCODED_PERCENT);
                while index + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(index));
                    let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vplus), vceqq_u8(chunk, vpct));
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        return Some(index + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    index += 16;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vplus: __m128i = _mm_set1_epi8(URL_ENCODED_PLUS as i8);
                let vpct: __m128i = _mm_set1_epi8(URL_ENCODED_PERCENT as i8);
                while index + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(index).cast::<__m128i>());
                    let hit: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vplus), _mm_cmpeq_epi8(chunk, vpct));
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return Some(index + (mask.trailing_zeros() as usize));
                    }
                    index += 16;
                }
            }
        }
        while index < len {
            let byte: u8 = bytes[index];
            if byte == URL_ENCODED_PLUS || byte == URL_ENCODED_PERCENT {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Decodes one percent-encoded form component.
    ///
    /// `+` is decoded as a space, `%XX` as the matching byte, and an invalid
    /// escape is kept verbatim instead of dropping the component.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw component of the form body.
    ///
    /// # Returns
    ///
    /// - `String` - The decoded component.
    #[inline(always)]
    fn decode_form_component(component: &str) -> String {
        Self::decode_form_component_inner(component, false)
    }

    /// Decodes one percent-encoded form component, skipping the ASCII check when `known_ascii` is `true`.
    ///
    /// # Arguments
    ///
    /// - `&str` - The raw component of the form body.
    /// - `bool` - `true` when the caller has already proven `component` is pure ASCII.
    ///
    /// # Returns
    ///
    /// - `String` - The decoded component.
    fn decode_form_component_inner(component: &str, known_ascii: bool) -> String {
        let bytes: &[u8] = component.as_bytes();
        let len: usize = bytes.len();
        let Some(first_escape) = Self::find_form_escape_offset(bytes) else {
            return component.to_owned();
        };
        let mut maybe_non_ascii: bool = !known_ascii && !component.is_ascii();
        let mut decoded: Vec<u8> = Vec::with_capacity(len);
        let src_ptr: *const u8 = bytes.as_ptr();
        let dst_ptr: *mut u8 = decoded.as_mut_ptr();
        let mut out_len: usize = first_escape;
        let mut index: usize = first_escape;
        // SAFETY: `decoded` has capacity `len`; `first_escape <= len` and `out_len <= index` holds
        // throughout every step because `+` maps 1->1, `%XX` maps 3->1, and literals map 1->1.
        unsafe {
            if first_escape > 0 {
                ptr::copy_nonoverlapping(src_ptr, dst_ptr, first_escape);
            }
            #[cfg(target_arch = "aarch64")]
            {
                let vplus: uint8x16_t = vdupq_n_u8(URL_ENCODED_PLUS);
                let vpct: uint8x16_t = vdupq_n_u8(URL_ENCODED_PERCENT);
                let vdelta: uint8x16_t = vdupq_n_u8(URL_ENCODED_PLUS_SPACE_XOR);
                while index + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(src_ptr.add(index));
                    let is_plus: uint8x16_t = vceqq_u8(chunk, vplus);
                    let is_pct: uint8x16_t = vceqq_u8(chunk, vpct);
                    let replaced: uint8x16_t = veorq_u8(chunk, vandq_u8(is_plus, vdelta));
                    vst1q_u8(dst_ptr.add(out_len), replaced);
                    if vmaxvq_u8(is_pct) == 0 {
                        index += 16;
                        out_len += 16;
                        continue;
                    }
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(is_pct), 4)),
                        0,
                    );
                    let pct_off: usize = (nibbles.trailing_zeros() as usize) >> 2;
                    index += pct_off;
                    out_len += pct_off;
                    if index + 2 < len
                        && let Some(value) =
                            Self::parse_hex_pair(&bytes[index + 1], &bytes[index + 2])
                    {
                        dst_ptr.add(out_len).write(value);
                        out_len += 1;
                        if value >= 0x80 {
                            maybe_non_ascii = true;
                        }
                        index += 3;
                    } else {
                        dst_ptr.add(out_len).write(URL_ENCODED_PERCENT);
                        out_len += 1;
                        index += 1;
                    }
                }
            }
            #[cfg(target_arch = "x86_64")]
            {
                let vplus: __m128i = _mm_set1_epi8(URL_ENCODED_PLUS as i8);
                let vpct: __m128i = _mm_set1_epi8(URL_ENCODED_PERCENT as i8);
                let vdelta: __m128i = _mm_set1_epi8(URL_ENCODED_PLUS_SPACE_XOR as i8);
                while index + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(src_ptr.add(index).cast::<__m128i>());
                    let is_plus: __m128i = _mm_cmpeq_epi8(chunk, vplus);
                    let is_pct: __m128i = _mm_cmpeq_epi8(chunk, vpct);
                    let replaced: __m128i = _mm_xor_si128(chunk, _mm_and_si128(is_plus, vdelta));
                    _mm_storeu_si128(dst_ptr.add(out_len).cast::<__m128i>(), replaced);
                    let pct_mask: i32 = _mm_movemask_epi8(is_pct);
                    if pct_mask == 0 {
                        index += 16;
                        out_len += 16;
                        continue;
                    }
                    let pct_off: usize = pct_mask.trailing_zeros() as usize;
                    index += pct_off;
                    out_len += pct_off;
                    if index + 2 < len
                        && let Some(value) =
                            Self::parse_hex_pair(&bytes[index + 1], &bytes[index + 2])
                    {
                        dst_ptr.add(out_len).write(value);
                        out_len += 1;
                        if value >= 0x80 {
                            maybe_non_ascii = true;
                        }
                        index += 3;
                    } else {
                        dst_ptr.add(out_len).write(URL_ENCODED_PERCENT);
                        out_len += 1;
                        index += 1;
                    }
                }
            }
            while index < len {
                let byte: u8 = bytes[index];
                if byte == URL_ENCODED_PLUS {
                    dst_ptr.add(out_len).write(URL_ENCODED_SPACE);
                    out_len += 1;
                    index += 1;
                } else if byte == URL_ENCODED_PERCENT
                    && index + 2 < len
                    && let Some(value) = Self::parse_hex_pair(&bytes[index + 1], &bytes[index + 2])
                {
                    dst_ptr.add(out_len).write(value);
                    out_len += 1;
                    if value >= 0x80 {
                        maybe_non_ascii = true;
                    }
                    index += 3;
                } else {
                    dst_ptr.add(out_len).write(byte);
                    out_len += 1;
                    index += 1;
                }
            }
            decoded.set_len(out_len);
        }
        if !maybe_non_ascii {
            // SAFETY: Input was pure ASCII and every decoded `%XX` byte was `< 0x80`.
            return unsafe { String::from_utf8_unchecked(decoded) };
        }
        String::from_utf8(decoded).unwrap_or_else(|err: FromUtf8Error| {
            String::from_utf8_lossy(err.as_bytes()).into_owned()
        })
    }

    /// Reads the two hexadecimal digits of a percent escape.
    ///
    /// # Arguments
    ///
    /// - `&u8` - The high digit of the escape.
    /// - `&u8` - The low digit of the escape.
    ///
    /// # Returns
    ///
    /// - `Option<u8>` - The decoded byte, or `None` when a digit is not hexadecimal.
    #[inline(always)]
    fn parse_hex_pair(high: &u8, low: &u8) -> Option<u8> {
        let high_digit: u8 = FORM_HEX_LUT[*high as usize];
        let low_digit: u8 = FORM_HEX_LUT[*low as usize];
        if (high_digit | low_digit) == FORM_HEX_INVALID {
            return None;
        }
        Some((high_digit << 4) | low_digit)
    }
}

/// Inherent implementation of [`BodyPart`].
impl BodyPart {
    /// Tries to get the form field name of this part.
    ///
    /// # Returns
    ///
    /// - `Option<&String>` - The declared field name, or `None` when
    ///   the part declares none.
    pub fn try_get_name(&self) -> Option<&String> {
        (!self.get_name().is_empty()).then_some(self.get_name())
    }

    /// Tries to get the uploaded file name of this part.
    ///
    /// # Returns
    ///
    /// - `Option<&String>` - The declared file name, or `None`
    ///   when this part is a plain field rather than a file upload.
    pub fn try_get_file_name(&self) -> Option<&String> {
        (!self.get_file_name().is_empty()).then_some(self.get_file_name())
    }

    /// Tries to get the media type declared by this part.
    ///
    /// # Returns
    ///
    /// - `Option<&String>` - The declared media type, or
    ///   `None` when the part declares none.
    pub fn try_get_content_type(&self) -> Option<&String> {
        (!self.get_content_type().is_empty()).then_some(self.get_content_type())
    }

    /// Tries to get the value of one of this part's headers.
    ///
    /// # Arguments
    ///
    /// - `K` - The header name, which must implement `AsRef<str>`.
    ///
    /// # Returns
    ///
    /// - `Option<&String>` - The header value, or `None`
    ///   when this part carries no such header.
    pub fn try_get_header<K>(&self, key: K) -> Option<&String>
    where
        K: AsRef<str>,
    {
        let key_ref: &str = key.as_ref();
        let bytes: &[u8] = key_ref.as_bytes();
        if !bytes.iter().any(|byte: &u8| byte.is_ascii_uppercase()) {
            return self.get_headers().get(key_ref);
        }
        if bytes.len() <= 64 {
            let mut stack_buf: StackBuf<u8, 64> = StackBuf::new();
            for &byte in bytes {
                let _: Result<(), u8> = stack_buf.try_push(byte.to_ascii_lowercase());
            }
            // SAFETY: Replacing ASCII uppercase bytes with ASCII lowercase preserves UTF-8 validity.
            let lower: &str = unsafe { from_utf8_unchecked(stack_buf.as_slice()) };
            return self.get_headers().get(lower);
        }
        self.get_headers().get(&key_ref.to_ascii_lowercase())
    }

    /// Tries to get this part's raw content.
    ///
    /// # Returns
    ///
    /// - `Option<&[u8]>` - The raw bytes, or `None` when the part is empty.
    pub fn try_get_data(&self) -> Option<&[u8]> {
        (!self.get_data().is_empty()).then(|| self.get_data().as_slice())
    }

    /// Tries to get this part's raw content as UTF-8 text.
    ///
    /// Invalid UTF-8 is replaced rather than rejected, so a binary upload
    /// read as text yields its readable bytes instead of `None`.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The decoded text, or `None` when the
    ///   part is empty.
    pub fn try_get_text(&self) -> Option<String> {
        self.try_get_data()
            .map(|data: &[u8]| String::from_utf8_lossy(data).into_owned())
    }
}
