use super::*;

/// Enables parsing a string into a `Compress` enum variant.
///
/// This implementation allows converting string representations of compression
/// algorithms (like "gzip", "deflate", "br") into their corresponding `Compress`
/// enum variants. If the string does not match any known compression types,
/// it defaults to `Compress::Unknown`.
impl FromStr for Compress {
    type Err = ();

    /// Parses a string into a `Compress` enum variant.
    ///
    /// This method converts string representations of compression algorithms
    /// (case-insensitive) into their corresponding `Compress` enum variants.
    /// Unknown strings are converted to `Compress::Unknown`.
    ///
    /// # Arguments
    ///
    /// - `&str` - The string to parse, which should be a compression algorithm name.
    ///
    /// # Returns
    ///
    /// - `Result<Self, Self::Err>` - Returns `Ok` with the matching `Compress` variant,
    ///   or `Ok(Compress::Unknown)` for unknown strings. Never returns `Err`.
    #[inline(always)]
    fn from_str(data: &str) -> Result<Self, Self::Err> {
        let bytes: &[u8] = data.as_bytes();
        match bytes.len() {
            2 if (bytes[0] | BYTE_CASE_BIT) == BYTE_B_LOWER
                && (bytes[1] | BYTE_CASE_BIT) == BYTE_R_LOWER =>
            {
                Ok(Self::Br)
            }
            4 if (u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0x2020_2020)
                == CODING_GZIP_U32 =>
            {
                Ok(Self::Gzip)
            }
            6 if bytes.eq_ignore_ascii_case(CODING_X_GZIP_BYTES) => Ok(Self::Gzip),
            7 if bytes.eq_ignore_ascii_case(CODING_DEFLATE_BYTES) => Ok(Self::Deflate),
            _ => Ok(Self::Unknown),
        }
    }
}

/// Implements the `Display` trait for the `Compress` enum.
///
/// This allows the `Compress` enum variants to be formatted as strings,
/// typically used for outputting the `Content-Encoding` header value.
impl fmt::Display for Compress {
    /// Formats the `Compress` value as its `Content-Encoding` header token.
    ///
    /// `Compress::Unknown` formats as the empty string, since it has no
    /// `Content-Encoding` representation.
    ///
    /// # Arguments
    ///
    /// - `&mut fmt::Formatter<'_>` - The formatter to write the value into.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - The result of the formatting operation.
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Provides methods for interacting with the `Compress` enum.
impl Compress {
    /// Checks if the current instance is of the `Unknown` type.
    ///
    /// This method compares the current instance with the `Unknown` variant of the enum.
    /// It returns `true` if the instance is of type `Unknown`, otherwise `false`.
    ///
    /// # Returns
    ///
    /// - `bool`: `true` if the instance is of type `Unknown`, `false` otherwise.
    #[inline(always)]
    pub fn is_unknown(&self) -> bool {
        *self == Self::Unknown
    }

    /// Renders the coding as its `Content-Encoding` field token.
    ///
    /// # Returns
    ///
    /// - `&'static str` - The token, empty for [`Compress::Unknown`].
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match *self {
            Self::Gzip => CONTENT_ENCODING_GZIP,
            Self::Deflate => CONTENT_ENCODING_DEFLATE,
            Self::Br => CONTENT_ENCODING_BROTLI,
            Self::Unknown => EMPTY_STR,
        }
    }

    /// Picks the coding this crate supports best out of an `Accept-Encoding` field value.
    ///
    /// The field is a comma separated list of codings, and every coding may carry a
    /// `q` parameter that scales how much the client wants it, so `gzip;q=0.5, br`
    /// asks for Brotli before Gzip. A coding the client refuses with `q=0` is never
    /// picked, a coding this crate does not implement is ignored, and the `*` coding
    /// stands for every supported coding the field does not name. Two codings the
    /// client wants equally are resolved in favour of the smaller output, so the
    /// answer is `br`, then `gzip`, then `deflate`, whatever order the field lists
    /// them in.
    ///
    /// The field is parsed without allocating, so a server may negotiate the coding
    /// of every response without a heap cost of its own.
    ///
    /// # Arguments
    ///
    /// - `H` - The field value, which requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - The coding to answer with, or `None` when the client
    ///   accepts none of the codings this crate implements.
    #[inline]
    pub fn from_accept_encoding<H>(header: H) -> Option<Self>
    where
        H: AsRef<str>,
    {
        let raw: &str = header.as_ref();
        match raw {
            ACCEPT_ENCODING_FAST_GZIP_DEFLATE_BR_ZSTD
            | ACCEPT_ENCODING_FAST_GZIP_DEFLATE_BR
            | ACCEPT_ENCODING_FAST_BR_GZIP_DEFLATE
            | CONTENT_ENCODING_BROTLI => return Some(Self::Br),
            ACCEPT_ENCODING_FAST_GZIP_DEFLATE | CONTENT_ENCODING_GZIP => return Some(Self::Gzip),
            CONTENT_ENCODING_DEFLATE => return Some(Self::Deflate),
            EMPTY_STR => return None,
            _ => {}
        }
        let raw_bytes: &[u8] = raw.as_bytes();
        if Self::find_byte_simd(raw_bytes, BYTE_SEMICOLON).is_none() {
            return Self::from_accept_encoding_unweighted(raw_bytes);
        }
        let mut brotli: Option<u16> = None;
        let mut gzip: Option<u16> = None;
        let mut deflate: Option<u16> = None;
        let mut wildcard: Option<u16> = None;
        let mut rest: &[u8] = raw_bytes;
        loop {
            let (item, next_rest): (&[u8], &[u8]) = match Self::find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            if let Some((coding, quality)) = Self::split_accept_item_bytes(item) {
                match coding.len() {
                    1 if coding[0] == BYTE_WILDCARD => {
                        wildcard = Some(quality);
                    }
                    2 if (coding[0] | BYTE_CASE_BIT) == BYTE_B_LOWER
                        && (coding[1] | BYTE_CASE_BIT) == BYTE_R_LOWER =>
                    {
                        brotli = Some(quality);
                    }
                    4 if (u32::from_ne_bytes([coding[0], coding[1], coding[2], coding[3]])
                        | 0x2020_2020)
                        == CODING_GZIP_U32 =>
                    {
                        gzip = Some(gzip.map_or(quality, |prev: u16| prev.max(quality)));
                    }
                    6 if coding.eq_ignore_ascii_case(CODING_X_GZIP_BYTES) => {
                        gzip = Some(gzip.map_or(quality, |prev: u16| prev.max(quality)));
                    }
                    7 if coding.eq_ignore_ascii_case(CODING_DEFLATE_BYTES) => {
                        deflate = Some(quality);
                    }
                    _ => {}
                }
            }
            if next_rest.is_empty() {
                break;
            }
            rest = next_rest;
        }
        let candidates: [(Self, Option<u16>); 3] = [
            (Self::Br, brotli),
            (Self::Gzip, gzip),
            (Self::Deflate, deflate),
        ];
        let mut best: Option<Self> = None;
        let mut best_quality: u16 = 0;
        for (coding, quality) in candidates {
            let quality: u16 = quality.or(wildcard).unwrap_or(0);
            if quality <= best_quality {
                continue;
            }
            best = Some(coding);
            best_quality = quality;
        }
        best
    }

    /// Locates the first occurrence of `needle` inside `bytes` using overlapping-tail 16-byte SIMD.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    /// - `u8` - Target delimiter byte.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Byte offset of the first match, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
        let len: usize = bytes.len();
        #[cfg(target_arch = "aarch64")]
        {
            if len >= 16 {
                let ptr: *const u8 = bytes.as_ptr();
                // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
                unsafe {
                    let vneedle: uint8x16_t = vdupq_n_u8(needle);
                    let mut idx: usize = 0;
                    while idx + 16 < len {
                        let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(idx)), vneedle);
                        if vmaxvq_u8(eq) != 0 {
                            let nibbles: u64 = vget_lane_u64(
                                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                                0,
                            );
                            return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                        }
                        idx += 16;
                    }
                    let tail_start: usize = len - 16;
                    let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vneedle);
                    if vmaxvq_u8(eq) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        );
                        return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    return None;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            if len >= 16 {
                let ptr: *const u8 = bytes.as_ptr();
                // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
                unsafe {
                    let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                    let mut idx: usize = 0;
                    while idx + 16 < len {
                        let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(
                            _mm_loadu_si128(ptr.add(idx).cast::<__m128i>()),
                            vneedle,
                        ));
                        if mask != 0 {
                            return Some(idx + (mask.trailing_zeros() as usize));
                        }
                        idx += 16;
                    }
                    let tail_start: usize = len - 16;
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(
                        _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>()),
                        vneedle,
                    ));
                    if mask != 0 {
                        return Some(tail_start + (mask.trailing_zeros() as usize));
                    }
                    return None;
                }
            }
        }
        let mut i: usize = 0;
        while i < len {
            if bytes[i] == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Fast zero-parameter negotiation path when `Accept-Encoding` contains no `;` quality weights.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw `Accept-Encoding` header bytes without any `;`.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Best supported coding (`br > gzip > deflate`), or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn from_accept_encoding_unweighted(raw_bytes: &[u8]) -> Option<Self> {
        let mut has_gzip: bool = false;
        let mut has_deflate: bool = false;
        let mut rest: &[u8] = raw_bytes;
        loop {
            let (item, next_rest): (&[u8], &[u8]) = match Self::find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let coding: &[u8] = item.trim_ascii();
            match coding.len() {
                1 if coding[0] == BYTE_WILDCARD => return Some(Self::Br),
                2 if (coding[0] | BYTE_CASE_BIT) == BYTE_B_LOWER
                    && (coding[1] | BYTE_CASE_BIT) == BYTE_R_LOWER =>
                {
                    return Some(Self::Br);
                }
                4 if (u32::from_ne_bytes([coding[0], coding[1], coding[2], coding[3]])
                    | 0x2020_2020)
                    == CODING_GZIP_U32 =>
                {
                    has_gzip = true;
                }
                6 if coding.eq_ignore_ascii_case(CODING_X_GZIP_BYTES) => {
                    has_gzip = true;
                }
                7 if coding.eq_ignore_ascii_case(CODING_DEFLATE_BYTES) => {
                    has_deflate = true;
                }
                _ => {}
            }
            if next_rest.is_empty() {
                break;
            }
            rest = next_rest;
        }
        if has_gzip {
            return Some(Self::Gzip);
        }
        if has_deflate {
            return Some(Self::Deflate);
        }
        None
    }

    /// Splits one entry of an `Accept-Encoding` byte slice into its coding and scaled quality (`0..=1000`).
    ///
    /// A quality that is absent counts as `1000` (`1.0`), and a quality that is present but
    /// does not match RFC 9110 Section 12.4.2 grammar refuses the entry.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The entry bytes, with or without parameters.
    ///
    /// # Returns
    ///
    /// - `Option<(&[u8], u16)>` - The trimmed coding bytes and scaled quality (`0..=1000`), or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn split_accept_item_bytes(item: &[u8]) -> Option<(&[u8], u16)> {
        let (coding_raw, mut params): (&[u8], &[u8]) =
            match Self::find_byte_simd(item, BYTE_SEMICOLON) {
                Some(pos) => (&item[..pos], &item[pos + 1..]),
                None => (item, &[]),
            };
        let coding: &[u8] = coding_raw.trim_ascii();
        if coding.is_empty() {
            return None;
        }
        if params.is_empty() {
            return Some((coding, DEFAULT_QUALITY_MILLI));
        }
        loop {
            let (param, next_params): (&[u8], &[u8]) =
                match Self::find_byte_simd(params, BYTE_SEMICOLON) {
                    Some(pos) => (&params[..pos], &params[pos + 1..]),
                    None => (params, &[]),
                };
            if let Some(eq_pos) = Self::find_byte_simd(param, BYTE_EQUALS) {
                let name: &[u8] = param[..eq_pos].trim_ascii();
                if name.len() == 1 && (name[0] | BYTE_CASE_BIT) == BYTE_Q_LOWER {
                    let quality: u16 = Self::parse_qvalue(param[eq_pos + 1..].trim_ascii())?;
                    return Some((coding, quality));
                }
            }
            if next_params.is_empty() {
                break;
            }
            params = next_params;
        }
        Some((coding, DEFAULT_QUALITY_MILLI))
    }

    /// Validates and parses an RFC 9110 Section 12.4.2 quality value (`qvalue`) into `0..=1000`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The trimmed quality parameter value bytes.
    ///
    /// # Returns
    ///
    /// - `Option<u16>` - Scaled quality in `0..=1000`, or `None` when syntactically invalid.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn parse_qvalue(bytes: &[u8]) -> Option<u16> {
        match bytes {
            [QVALUE_DIGIT_ZERO] => Some(0),
            [QVALUE_DIGIT_ONE] => Some(1000),
            [QVALUE_DIGIT_ZERO, QVALUE_DECIMAL_POINT] => Some(0),
            [QVALUE_DIGIT_ZERO, QVALUE_DECIMAL_POINT, d1] if d1.is_ascii_digit() => {
                Some(u16::from(d1 - QVALUE_DIGIT_ZERO) * 100)
            }
            [QVALUE_DIGIT_ZERO, QVALUE_DECIMAL_POINT, d1, d2]
                if d1.is_ascii_digit() && d2.is_ascii_digit() =>
            {
                Some(
                    u16::from(d1 - QVALUE_DIGIT_ZERO) * 100
                        + u16::from(d2 - QVALUE_DIGIT_ZERO) * 10,
                )
            }
            [QVALUE_DIGIT_ZERO, QVALUE_DECIMAL_POINT, d1, d2, d3]
                if d1.is_ascii_digit() && d2.is_ascii_digit() && d3.is_ascii_digit() =>
            {
                Some(
                    u16::from(d1 - QVALUE_DIGIT_ZERO) * 100
                        + u16::from(d2 - QVALUE_DIGIT_ZERO) * 10
                        + u16::from(d3 - QVALUE_DIGIT_ZERO),
                )
            }
            [QVALUE_DIGIT_ONE, QVALUE_DECIMAL_POINT, frac @ ..]
                if frac.len() <= 3 && frac.iter().all(|byte: &u8| *byte == QVALUE_DIGIT_ZERO) =>
            {
                Some(1000)
            }
            _ => None,
        }
    }

    /// Extracts the compression type from an HTTP header.
    ///
    /// This function looks for the `Content-Encoding` header in the provided `Header` and attempts
    /// to parse it into a `Compress` enum value.
    ///
    /// # Arguments
    ///
    /// - `&HashMap<String, String, BuildHasherDefault<XxHash3_64>>` - The HTTP header from which
    ///   the compression type is to be extracted.
    ///
    /// # Returns
    ///
    /// - `Self` - The `Compress` value corresponding to the `Content-Encoding` header, or
    ///   `Compress::Unknown` if the header does not match any known compression types.
    #[inline(always)]
    pub fn from(header: &HashMap<String, String, BuildHasherDefault<XxHash3_64>>) -> Self {
        if header.len() <= 8 {
            let mut fallback: Option<&String> = None;
            for (key, value) in header {
                if key.len() == CONTENT_ENCODING.len() {
                    if key.as_bytes() == CONTENT_ENCODING.as_bytes() {
                        return value.parse::<Compress>().unwrap_or_default();
                    }
                    if fallback.is_none() && key.eq_ignore_ascii_case(CONTENT_ENCODING) {
                        fallback = Some(value);
                    }
                }
            }
            return fallback
                .map(|value: &String| value.parse::<Compress>().unwrap_or_default())
                .unwrap_or_default();
        }
        header
            .get(CONTENT_ENCODING)
            .or_else(|| {
                header
                    .iter()
                    .find(|(key, _): &(&String, &String)| {
                        key.eq_ignore_ascii_case(CONTENT_ENCODING)
                    })
                    .map(|(_, value): (&String, &String)| value)
            })
            .map(|value: &String| value.parse::<Compress>().unwrap_or_default())
            .unwrap_or_default()
    }

    /// Decompresses the given data based on the selected compression algorithm.
    ///
    /// This method takes a byte slice of compressed data and decompresses it using one of the following
    /// compression algorithms, depending on the variant of the enum it is called on:
    /// - `Gzip` - Decompresses using Gzip compression.
    /// - `Deflate` - Decompresses using Deflate compression.
    /// - `Br` - Decompresses using Brotli compression.
    /// - `Unknown` - Returns the input data as-is (no decompression performed).
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - A reference to a byte slice containing the compressed data to be decoded.
    /// - `usize` - The buffer size to use for the decompression process. A larger buffer size can
    ///   improve performance for larger datasets.
    ///
    /// # Returns
    ///
    /// - `Cow<'a, [u8]>` - The decompressed data. If the compression algorithm
    ///   is `Unknown`, the original data is returned borrowed without copying. Otherwise,
    ///   the decompressed data is returned as an owned `Vec<u8>`.
    pub fn decode<'a>(&self, data: &'a [u8], buffer_size: usize) -> Cow<'a, [u8]> {
        match self {
            Self::Gzip => gzip::decode(data, buffer_size),
            Self::Deflate => deflate::decode(data, buffer_size),
            Self::Br => brotli::decode(data, buffer_size),
            Self::Unknown => Cow::Borrowed(data),
        }
    }

    /// Compresses the given data based on the selected compression algorithm.
    ///
    /// This method takes a byte slice of data and compresses it using one of the following
    /// compression algorithms, depending on the variant of the enum it is called on:
    /// - `Gzip` - Compresses using Gzip compression.
    /// - `Deflate` - Compresses using Deflate compression.
    /// - `Br` - Compresses using Brotli compression.
    /// - `Unknown` - Returns the input data as-is (no compression performed).
    ///
    /// # Arguments
    ///
    /// - `&'a [u8]` - A reference to a byte slice containing the data to be compressed.
    /// - `usize` - The buffer size to use for the compression process. A larger buffer size can
    ///   improve performance for larger datasets.
    ///
    /// # Returns
    ///
    /// - `Cow<'a, [u8]>` - The compressed data. If the compression algorithm
    ///   is `Unknown`, the original data is returned borrowed without copying. Otherwise,
    ///   the compressed data is returned as an owned `Vec<u8>`.
    pub fn encode<'a>(&self, data: &'a [u8], buffer_size: usize) -> Cow<'a, [u8]> {
        match self {
            Self::Gzip => gzip::encode(data, buffer_size),
            Self::Deflate => deflate::encode(data, buffer_size),
            Self::Br => brotli::encode(data, buffer_size),
            Self::Unknown => Cow::Borrowed(data),
        }
    }

    /// Appends compressed bytes for `data` directly into caller buffer `out` without allocating when capacity suffices.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input bytes to compress.
    /// - `&mut Vec<u8>` - Destination byte buffer.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when compression succeeded or encoding is `Unknown`.
    #[inline]
    pub fn encode_into(&self, data: &[u8], out: &mut Vec<u8>) -> bool {
        match self {
            Self::Gzip => gzip::encode_into(data, out),
            Self::Deflate => deflate::encode_into(data, out),
            Self::Br => brotli::encode_into(data, out),
            Self::Unknown => {
                out.extend_from_slice(data);
                true
            }
        }
    }
}
