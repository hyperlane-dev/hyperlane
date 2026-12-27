use super::*;

/// Inherent implementation of [`ChunkedDecoder`].
impl ChunkedDecoder {
    /// Creates a fresh incremental chunked decoder.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized decoder positioned at byte offset `0`.
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            cursor: 0,
            decoded: Vec::new(),
            wire_end: None,
        }
    }

    /// Incrementally parses newly arrived wire bytes starting from the saved cursor.
    ///
    /// Decodes complete chunks directly into the output buffer in a single O(N) pass,
    /// avoiding O(N^2) rescanning on multi-read chunked responses.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Complete raw body slice accumulated after the response head so far.
    ///
    /// # Returns
    ///
    /// - `Result<bool, RequestError>` - `Ok(true)` once the terminating chunk and trailers are complete.
    #[inline]
    pub(crate) fn advance(&mut self, body_bytes: &[u8]) -> Result<bool, RequestError> {
        let Self {
            cursor,
            decoded,
            wire_end,
        } = self;
        if wire_end.is_some() {
            return Ok(true);
        }
        let total_len: usize = body_bytes.len();
        while *cursor < total_len {
            let mut fast_size: usize = 0;
            let mut fast_idx: usize = *cursor;
            let fast_limit: usize = (fast_idx + 8).min(total_len);
            while fast_idx < fast_limit {
                let nibble: u8 = PARSER_HEX_LUT[usize::from(body_bytes[fast_idx])];
                if nibble == PARSER_HEX_INVALID {
                    break;
                }
                fast_size = (fast_size << 4) | usize::from(nibble);
                fast_idx += 1;
            }
            let (chunk_size, data_start): (usize, usize) = if fast_idx > *cursor
                && fast_idx + 1 < total_len
                && body_bytes[fast_idx] == b'\r'
                && body_bytes[fast_idx + 1] == b'\n'
                && fast_size <= MAX_RESPONSE_CHUNK_SIZE
            {
                (fast_size, fast_idx + HTTP_BR_BYTES.len())
            } else {
                let Some(line_end) = find_crlf(body_bytes, *cursor) else {
                    return Ok(false);
                };
                let parsed_size: usize = parse_chunk_size(&body_bytes[*cursor..line_end])?;
                (parsed_size, line_end + HTTP_BR_BYTES.len())
            };
            if chunk_size == 0 {
                if body_bytes[data_start..].starts_with(HTTP_CARRIAGE_RETURN_LINE_FEED) {
                    let end: usize = data_start + HTTP_BR_BYTES.len();
                    *cursor = end;
                    *wire_end = Some(end);
                    return Ok(true);
                }
                if let Some(trailer_end) = find_double_crlf(body_bytes, data_start) {
                    let end: usize = trailer_end + HTTP_BR_BYTES.len() * 2;
                    let _: Option<&[u8]> =
                        validate_header_block(&body_bytes[data_start..end], &[], false)?;
                    *cursor = end;
                    *wire_end = Some(end);
                    return Ok(true);
                }
                if body_bytes.len().saturating_sub(data_start) > MAX_RESPONSE_HEAD_BYTES {
                    return Err(RequestError::Request(RESPONSE_TOO_LARGE.to_owned()));
                }
                return Ok(false);
            }
            let next_decoded_len: usize = decoded
                .len()
                .checked_add(chunk_size)
                .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
            if next_decoded_len > MAX_RESPONSE_BODY_BYTES {
                return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
            }
            let data_end: usize = data_start
                .checked_add(chunk_size)
                .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
            let next: usize = data_end
                .checked_add(HTTP_BR_BYTES.len())
                .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
            if next > body_bytes.len() {
                return Ok(false);
            }
            if &body_bytes[data_end..next] != HTTP_BR_BYTES {
                return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
            }
            if decoded.is_empty()
                && next + CHUNKED_ZERO_END.len() <= total_len
                && &body_bytes[next..next + CHUNKED_ZERO_END.len()] == CHUNKED_ZERO_END
            {
                *decoded = body_bytes[data_start..data_end].to_vec();
                let end: usize = next + CHUNKED_ZERO_END.len();
                *cursor = end;
                *wire_end = Some(end);
                return Ok(true);
            }
            if decoded.is_empty() {
                decoded.reserve(total_len.saturating_sub(*cursor));
            }
            let cur_len: usize = decoded.len();
            if decoded.capacity() - cur_len >= chunk_size {
                // SAFETY: Spare capacity is at least `chunk_size` and source does not alias `decoded`.
                unsafe {
                    ptr::copy_nonoverlapping(
                        body_bytes.as_ptr().add(data_start),
                        decoded.as_mut_ptr().add(cur_len),
                        chunk_size,
                    );
                    decoded.set_len(cur_len + chunk_size);
                }
            } else {
                decoded.extend_from_slice(&body_bytes[data_start..data_end]);
            }
            *cursor = next;
        }
        Ok(false)
    }

    /// Reports whether extra unread bytes trailed after the terminating chunk block.
    ///
    /// # Arguments
    ///
    /// - `usize` - Total raw wire body length received after the response head.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the body is incomplete or contains trailing bytes.
    #[inline(always)]
    pub(crate) fn has_trailing(&self, body_len: usize) -> bool {
        let Self { wire_end, .. } = self;
        match *wire_end {
            Some(end) => end != body_len,
            None => true,
        }
    }

    /// Consumes a completed decoder and returns the decoded payload bytes directly.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Decoded payload bytes.
    #[inline(always)]
    pub(crate) fn take_decoded(self) -> Vec<u8> {
        let Self { decoded, .. } = self;
        decoded
    }

    /// Consumes the decoder and returns the decoded payload bytes if complete.
    ///
    /// # Returns
    ///
    /// - `Result<Vec<u8>, RequestError>` - Decoded payload, or incomplete framing error.
    #[inline(always)]
    pub(crate) fn into_decoded(self) -> Result<Vec<u8>, RequestError> {
        let Self {
            decoded, wire_end, ..
        } = self;
        if wire_end.is_some() {
            Ok(decoded)
        } else {
            Err(RequestError::HttpRequestPartsInsufficient(
                HttpStatus::BadRequest,
            ))
        }
    }
}
