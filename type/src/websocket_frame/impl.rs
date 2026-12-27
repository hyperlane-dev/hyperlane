use super::*;

/// Implements the `Default` trait for `WebSocketFrame`.
///
/// Provides a default `WebSocketFrame` with `fin: false`, `opcode: WebSocketOpcode::Text`,
/// `mask: false`, and an empty `payload_data`.
impl Default for WebSocketFrame {
    /// Returns the default `WebSocketFrame`.
    ///
    /// # Returns
    ///
    /// - `Self` - A default `WebSocketFrame` instance.
    #[inline(always)]
    fn default() -> Self {
        Self {
            fin: false,
            opcode: WebSocketOpcode::Text,
            mask: false,
            payload_data: Vec::new(),
        }
    }
}

/// Inherent implementation of [`WebSocketOpcode`].
impl WebSocketOpcode {
    /// Creates a `WebSocketOpcode` from a raw u8 value.
    ///
    /// # Arguments
    ///
    /// - `u8` - The raw opcode value.
    ///
    /// # Returns
    ///
    /// - `Self` - A `WebSocketOpcode` enum variant corresponding to the raw value.
    #[inline(always)]
    pub fn from_u8(opcode: u8) -> Self {
        match opcode {
            0x0 => Self::Continuation,
            0x1 => Self::Text,
            0x2 => Self::Binary,
            0x8 => Self::Close,
            0x9 => Self::Ping,
            0xA => Self::Pong,
            _ => Self::Reserved(opcode),
        }
    }

    /// Converts the `WebSocketOpcode` to its raw u8 value.
    ///
    /// # Returns
    ///
    /// - `u8` - The raw u8 value of the opcode.
    #[inline(always)]
    pub fn to_u8(&self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
            Self::Reserved(code) => *code,
        }
    }

    /// Checks if the opcode is a control frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode represents a control frame (Close, Ping, Pong), otherwise `false`.
    #[inline(always)]
    pub fn is_control(&self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }

    /// Checks if the opcode is a data frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode represents a data frame (Text, Binary, Continuation), otherwise `false`.
    #[inline(always)]
    pub fn is_data(&self) -> bool {
        matches!(self, Self::Text | Self::Binary | Self::Continuation)
    }

    /// Checks if the opcode is a continuation frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Continuation`, otherwise `false`.
    #[inline(always)]
    pub fn is_continuation(&self) -> bool {
        matches!(self, Self::Continuation)
    }

    /// Checks if the opcode is a text frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Text`, otherwise `false`.
    #[inline(always)]
    pub fn is_text(&self) -> bool {
        matches!(self, Self::Text)
    }

    /// Checks if the opcode is a binary frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Binary`, otherwise `false`.
    #[inline(always)]
    pub fn is_binary(&self) -> bool {
        matches!(self, Self::Binary)
    }

    /// Checks if the opcode is a close frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Close`, otherwise `false`.
    #[inline(always)]
    pub fn is_close(&self) -> bool {
        matches!(self, Self::Close)
    }

    /// Checks if the opcode is a ping frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Ping`, otherwise `false`.
    #[inline(always)]
    pub fn is_ping(&self) -> bool {
        matches!(self, Self::Ping)
    }

    /// Checks if the opcode is a pong frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Pong`, otherwise `false`.
    #[inline(always)]
    pub fn is_pong(&self) -> bool {
        matches!(self, Self::Pong)
    }

    /// Checks if the opcode is a reserved frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Reserved(_)`, otherwise `false`.
    #[inline(always)]
    pub fn is_reserved(&self) -> bool {
        matches!(self, Self::Reserved(_))
    }
}

/// Inherent implementation of [`WebSocketFrame`].
impl WebSocketFrame {
    /// Decodes a WebSocket frame from the provided data slice.
    ///
    /// This function parses the raw bytes from a WebSocket stream according to the WebSocket protocol
    /// specification to reconstruct a `WebSocketFrame`. It handles FIN bit, opcode, mask bit,
    /// payload length (including extended lengths), mask key, and the payload data itself.
    ///
    /// # Arguments
    ///
    /// - `D` - The raw data to decode into a WebSocket frame, which requires the `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<(WebSocketFrame, usize)>` - `Some((frame, consumed))` when the frame is
    ///   successfully decoded, otherwise `None` when the frame is incomplete or malformed.
    #[inline]
    pub fn decode_ws_frame<D>(data: D) -> Option<(WebSocketFrame, usize)>
    where
        D: AsRef<[u8]>,
    {
        let data_ref: &[u8] = data.as_ref();
        let data_len: usize = data_ref.len();
        if data_len < 2 {
            return None;
        }
        let b0: u8 = data_ref[0];
        let b1: u8 = data_ref[1];
        let fin: bool = (b0 & 0b1000_0000) != 0;
        let opcode: WebSocketOpcode = WebSocketOpcode::from_u8(b0 & 0b0000_1111);
        let mask: bool = (b1 & 0b1000_0000) != 0;
        let len_code: u8 = b1 & 0b0111_1111;
        let mut index: usize = 2;
        let payload_len: usize = if len_code < 126 {
            len_code as usize
        } else if len_code == 126 {
            if data_len < 4 {
                return None;
            }
            index = 4;
            u16::from_be_bytes([data_ref[2], data_ref[3]]) as usize
        } else {
            if data_len < 10 {
                return None;
            }
            let raw_len: u64 = u64::from_be_bytes([
                data_ref[2],
                data_ref[3],
                data_ref[4],
                data_ref[5],
                data_ref[6],
                data_ref[7],
                data_ref[8],
                data_ref[9],
            ]);
            if (raw_len >> 63) != 0 {
                return None;
            }
            index = 10;
            usize::try_from(raw_len).ok()?
        };
        let mask_key: Option<[u8; 4]> = if mask {
            if data_len < index + 4 {
                return None;
            }
            let key: [u8; 4] = [
                data_ref[index],
                data_ref[index + 1],
                data_ref[index + 2],
                data_ref[index + 3],
            ];
            index += 4;
            Some(key)
        } else {
            None
        };
        let total_len: usize = index.checked_add(payload_len)?;
        if data_len < total_len {
            return None;
        }
        let payload: Vec<u8> = match mask_key {
            Some(key) => Self::copy_unmasked(&data_ref[index..total_len], key),
            None => data_ref[index..total_len].to_vec(),
        };
        let frame: WebSocketFrame = WebSocketFrame {
            fin,
            opcode,
            mask,
            payload_data: payload,
        };
        Some((frame, total_len))
    }

    /// Decodes and validates one WebSocket frame against RFC 6455 rules and a payload size cap.
    ///
    /// Unlike [`Self::decode_ws_frame`], this method rejects protocol violations immediately
    /// instead of waiting for more bytes, preventing memory exhaustion on oversized or
    /// malformed headers.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - The buffered unread wire bytes.
    /// - `usize` - The maximum permitted payload length in bytes.
    ///
    /// # Returns
    ///
    /// - `Result<Option<(WebSocketFrame, usize)>, RequestError>` - A decoded frame and consumed
    ///   byte count, `Ok(None)` when more wire bytes are needed, or a protocol error.
    pub(crate) fn decode_ws_frame_checked(
        data_ref: &[u8],
        max_payload_size: usize,
    ) -> Result<Option<(WebSocketFrame, usize)>, RequestError> {
        if data_ref.len() < 2 {
            return Ok(None);
        }
        let first_byte: u8 = data_ref[0];
        let second_byte: u8 = data_ref[1];
        if (first_byte & 0b0111_0000) != 0 {
            return Err(RequestError::WebSocketInvalidExtension(
                HttpStatus::BadRequest,
            ));
        }
        let fin: bool = (first_byte & 0b1000_0000) != 0;
        let opcode: WebSocketOpcode = WebSocketOpcode::from_u8(first_byte & 0b0000_1111);
        if opcode.is_reserved() {
            return Err(RequestError::WebSocketOpcodeUnsupported(
                HttpStatus::NotImplemented,
            ));
        }
        let mask: bool = (second_byte & 0b1000_0000) != 0;
        let len_code: u8 = second_byte & 0b0111_1111;
        if opcode.is_control() && (!fin || len_code >= 126) {
            return Err(RequestError::WebSocketPayloadCorrupted(
                HttpStatus::BadRequest,
            ));
        }
        let mut index: usize = 2;
        let payload_len: usize = if len_code == 126 {
            if data_ref.len() < index + 2 {
                return Ok(None);
            }
            let raw_len: u16 = u16::from_be_bytes([data_ref[index], data_ref[index + 1]]);
            if raw_len < 126 {
                return Err(RequestError::WebSocketPayloadCorrupted(
                    HttpStatus::BadRequest,
                ));
            }
            index += 2;
            usize::from(raw_len)
        } else if len_code == 127 {
            if data_ref.len() < index + 8 {
                return Ok(None);
            }
            let raw_len: u64 = u64::from_be_bytes([
                data_ref[index],
                data_ref[index + 1],
                data_ref[index + 2],
                data_ref[index + 3],
                data_ref[index + 4],
                data_ref[index + 5],
                data_ref[index + 6],
                data_ref[index + 7],
            ]);
            if (raw_len >> 63) != 0 || raw_len <= u64::from(u16::MAX) {
                return Err(RequestError::WebSocketPayloadCorrupted(
                    HttpStatus::BadRequest,
                ));
            }
            index += 8;
            usize::try_from(raw_len)
                .ok()
                .ok_or(RequestError::WebSocketFrameTooLarge(
                    HttpStatus::PayloadTooLarge,
                ))?
        } else {
            usize::from(len_code)
        };
        if max_payload_size != DEFAULT_LOW_SECURITY_MAX_BODY_SIZE && payload_len > max_payload_size
        {
            return Err(RequestError::WebSocketFrameTooLarge(
                HttpStatus::PayloadTooLarge,
            ));
        }
        let mask_key: Option<[u8; 4]> = if mask {
            if data_ref.len() < index + 4 {
                return Ok(None);
            }
            let key: [u8; 4] = [
                data_ref[index],
                data_ref[index + 1],
                data_ref[index + 2],
                data_ref[index + 3],
            ];
            index += 4;
            Some(key)
        } else {
            None
        };
        let total_len: usize =
            index
                .checked_add(payload_len)
                .ok_or(RequestError::WebSocketFrameTooLarge(
                    HttpStatus::PayloadTooLarge,
                ))?;
        if data_ref.len() < total_len {
            return Ok(None);
        }
        let payload: Vec<u8> = match mask_key {
            Some(key) => Self::copy_unmasked(&data_ref[index..total_len], key),
            None => data_ref[index..total_len].to_vec(),
        };
        let frame: WebSocketFrame = WebSocketFrame {
            fin,
            opcode,
            mask,
            payload_data: payload,
        };
        Ok(Some((frame, total_len)))
    }

    /// Copies `src` into a new `Vec<u8>` while applying a 4-byte RFC 6455 XOR mask in a single pass.
    ///
    /// Processes 32 bytes per iteration via four 64-bit XOR lanes (auto-vectorizing to NEON/AVX2)
    /// so masked frames avoid a second read-modify-write pass over the payload.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Masked source payload slice.
    /// - `[u8; 4]` - The 4-byte masking key.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Newly allocated unmasked payload bytes.
    #[inline]
    fn copy_unmasked(src: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
        let len: usize = src.len();
        let mut out: Vec<u8> = Vec::with_capacity(len);
        let mask_u32: u32 = u32::from_ne_bytes(mask_key);
        let mask_u64: u64 = (mask_u32 as u64) | ((mask_u32 as u64) << 32);
        let src_ptr: *const u8 = src.as_ptr();
        let dst_ptr: *mut u8 = out.as_mut_ptr();
        let mut offset: usize = 0;
        // SAFETY: `out` has capacity `len`, `src` has length `len`, and every unaligned read/write stays within `0..len`.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            {
                let mask_16: [u8; 16] = [
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                ];
                let vmask: uint8x16_t = vld1q_u8(mask_16.as_ptr());
                while offset + 32 <= len {
                    let v0: uint8x16_t = veorq_u8(vld1q_u8(src_ptr.add(offset)), vmask);
                    let v1: uint8x16_t = veorq_u8(vld1q_u8(src_ptr.add(offset + 16)), vmask);
                    vst1q_u8(dst_ptr.add(offset), v0);
                    vst1q_u8(dst_ptr.add(offset + 16), v1);
                    offset += 32;
                }
            }
            #[cfg(target_arch = "x86_64")]
            {
                let mask_16: [u8; 16] = [
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                    mask_key[0],
                    mask_key[1],
                    mask_key[2],
                    mask_key[3],
                ];
                let vmask: __m128i = _mm_loadu_si128(mask_16.as_ptr().cast::<__m128i>());
                while offset + 32 <= len {
                    let v0: __m128i = _mm_xor_si128(
                        _mm_loadu_si128(src_ptr.add(offset).cast::<__m128i>()),
                        vmask,
                    );
                    let v1: __m128i = _mm_xor_si128(
                        _mm_loadu_si128(src_ptr.add(offset + 16).cast::<__m128i>()),
                        vmask,
                    );
                    _mm_storeu_si128(dst_ptr.add(offset).cast::<__m128i>(), v0);
                    _mm_storeu_si128(dst_ptr.add(offset + 16).cast::<__m128i>(), v1);
                    offset += 32;
                }
            }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            {
                while offset + 32 <= len {
                    let w0: u64 = ptr::read_unaligned(src_ptr.add(offset).cast::<u64>()) ^ mask_u64;
                    let w1: u64 =
                        ptr::read_unaligned(src_ptr.add(offset + 8).cast::<u64>()) ^ mask_u64;
                    let w2: u64 =
                        ptr::read_unaligned(src_ptr.add(offset + 16).cast::<u64>()) ^ mask_u64;
                    let w3: u64 =
                        ptr::read_unaligned(src_ptr.add(offset + 24).cast::<u64>()) ^ mask_u64;
                    ptr::write_unaligned(dst_ptr.add(offset).cast::<u64>(), w0);
                    ptr::write_unaligned(dst_ptr.add(offset + 8).cast::<u64>(), w1);
                    ptr::write_unaligned(dst_ptr.add(offset + 16).cast::<u64>(), w2);
                    ptr::write_unaligned(dst_ptr.add(offset + 24).cast::<u64>(), w3);
                    offset += 32;
                }
            }
            while offset + 8 <= len {
                let w: u64 = RawCast::read_unaligned_at::<u64>(src_ptr, offset) ^ mask_u64;
                RawCast::write_unaligned_at::<u64>(dst_ptr, offset, w);
                offset += 8;
            }
            while offset + 4 <= len {
                let w: u32 = RawCast::read_unaligned_at::<u32>(src_ptr, offset) ^ mask_u32;
                RawCast::write_unaligned_at::<u32>(dst_ptr, offset, w);
                offset += 4;
            }
            let mut rem_idx: usize = 0;
            while offset < len {
                *dst_ptr.add(offset) = *src_ptr.add(offset) ^ mask_key[rem_idx];
                offset += 1;
                rem_idx += 1;
            }
            out.set_len(len);
        }
        out
    }

    /// Creates a list of response frames from the provided body.
    ///
    /// This method segments the response body into WebSocket frames, respecting the maximum frame size
    /// and handling UTF-8 character boundaries for text frames. It determines the appropriate opcode
    /// (Text or Binary) based on the body's content.
    ///
    /// # Arguments
    ///
    /// - `D` - A reference to a response body (payload) as a byte slice, which requires the
    ///   `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// - `Vec<Vec<u8>>` - A vector of `Vec<u8>` (byte vectors), where each element represents a framed WebSocket message.
    #[inline]
    pub fn create_frame_list<D>(data: D) -> Vec<Vec<u8>>
    where
        D: AsRef<[u8]>,
    {
        let data_ref: &[u8] = data.as_ref();
        let total_len: usize = data_ref.len();
        if total_len == 0 {
            return vec![vec![0x81, 0x00]];
        }
        let is_valid_utf8: bool = from_utf8(data_ref).is_ok();
        if total_len <= MAX_FRAME_SIZE {
            let first_byte: u8 = if is_valid_utf8 { 0x81 } else { 0x82 };
            if total_len < 126 {
                let total_frame_len: usize = 2 + total_len;
                let mut frame: Vec<u8> = Vec::with_capacity(total_frame_len);
                let mut writer: VecSpareWriter<'_> =
                    VecSpareWriter::with_reserved(&mut frame, total_frame_len);
                // SAFETY: `total_frame_len == 2 + total_len` matches the exact bytes written below.
                unsafe {
                    writer.write_byte_unchecked(first_byte);
                    writer.write_byte_unchecked(total_len as u8);
                    writer.write_bytes_unchecked(data_ref);
                }
                writer.finish();
                return vec![frame];
            }
            let total_frame_len: usize = 4 + total_len;
            let mut frame: Vec<u8> = Vec::with_capacity(total_frame_len);
            let header_bytes: [u8; 4] = [first_byte, 126, (total_len >> 8) as u8, total_len as u8];
            let mut writer: VecSpareWriter<'_> =
                VecSpareWriter::with_reserved(&mut frame, total_frame_len);
            // SAFETY: `total_frame_len == 4 + total_len` matches the exact bytes written below.
            unsafe {
                writer.write_bytes_unchecked(&header_bytes);
                writer.write_bytes_unchecked(data_ref);
            }
            writer.finish();
            return vec![frame];
        }
        let mut offset: usize = 0;
        let mut frames_list: Vec<Vec<u8>> = Vec::with_capacity((total_len / MAX_FRAME_SIZE) + 1);
        let mut is_first_frame: bool = true;
        let base_opcode: WebSocketOpcode = if is_valid_utf8 {
            WebSocketOpcode::Text
        } else {
            WebSocketOpcode::Binary
        };
        while offset < total_len {
            let remaining: usize = total_len - offset;
            let mut frame_size: usize = remaining.min(MAX_FRAME_SIZE);
            if is_valid_utf8 && frame_size < remaining {
                while (data_ref[offset + frame_size] & 0xC0) == 0x80 {
                    frame_size -= 1;
                }
            }
            let opcode: WebSocketOpcode = if is_first_frame {
                base_opcode
            } else {
                WebSocketOpcode::Continuation
            };
            let fin: u8 = if remaining > frame_size { 0x00 } else { 0x80 };
            let opcode_byte: u8 = opcode.to_u8() & 0x0F;
            let header_len: usize = if frame_size < 126 { 2 } else { 4 };
            let total_frame_len: usize = header_len + frame_size;
            let mut frame: Vec<u8> = Vec::with_capacity(total_frame_len);
            let end: usize = offset + frame_size;
            let mut writer: VecSpareWriter<'_> =
                VecSpareWriter::with_reserved(&mut frame, total_frame_len);
            // SAFETY: `total_frame_len == header_len + frame_size` matches the exact bytes written below.
            unsafe {
                writer.write_byte_unchecked(fin | opcode_byte);
                if frame_size < 126 {
                    writer.write_byte_unchecked(frame_size as u8);
                } else {
                    writer.write_byte_unchecked(126);
                    let len_bytes: [u8; 2] = (frame_size as u16).to_be_bytes();
                    writer.write_bytes_unchecked(&len_bytes);
                }
                writer.write_bytes_unchecked(&data_ref[offset..end]);
            }
            writer.finish();
            frames_list.push(frame);
            offset = end;
            is_first_frame = false;
        }
        frames_list
    }

    /// Compresses one 64-byte SHA-1 block into `hash_state`.
    ///
    /// # Arguments
    ///
    /// - `&mut [u32; 5]` - Running SHA-1 state words.
    /// - `&[u8; 64]` - One 512-bit input block.
    #[inline]
    fn sha1_compress_block(hash_state: &mut [u32; 5], block: &[u8; 64]) {
        let mut message_schedule: [u32; 80] = [0u32; 80];
        let (words, _): (&[[u8; 4]], &[u8]) = block.as_chunks::<4>();
        for (chunk_index, block_chunk) in words.iter().enumerate() {
            message_schedule[chunk_index] = u32::from_be_bytes(*block_chunk);
        }
        for schedule_index in 16..80 {
            message_schedule[schedule_index] = (message_schedule[schedule_index - 3]
                ^ message_schedule[schedule_index - 8]
                ^ message_schedule[schedule_index - 14]
                ^ message_schedule[schedule_index - 16])
                .rotate_left(1);
        }
        let [mut hash_a, mut hash_b, mut hash_c, mut hash_d, mut hash_e] = *hash_state;
        for &schedule_word in &message_schedule[0..20] {
            let round_function: u32 = (hash_b & hash_c) | (!hash_b & hash_d);
            let temp: u32 = hash_a
                .rotate_left(5)
                .wrapping_add(round_function)
                .wrapping_add(hash_e)
                .wrapping_add(0x5A82_7999)
                .wrapping_add(schedule_word);
            hash_e = hash_d;
            hash_d = hash_c;
            hash_c = hash_b.rotate_left(30);
            hash_b = hash_a;
            hash_a = temp;
        }
        for &schedule_word in &message_schedule[20..40] {
            let round_function: u32 = hash_b ^ hash_c ^ hash_d;
            let temp: u32 = hash_a
                .rotate_left(5)
                .wrapping_add(round_function)
                .wrapping_add(hash_e)
                .wrapping_add(0x6ED9_EBA1)
                .wrapping_add(schedule_word);
            hash_e = hash_d;
            hash_d = hash_c;
            hash_c = hash_b.rotate_left(30);
            hash_b = hash_a;
            hash_a = temp;
        }
        for &schedule_word in &message_schedule[40..60] {
            let round_function: u32 = (hash_b & hash_c) | (hash_b & hash_d) | (hash_c & hash_d);
            let temp: u32 = hash_a
                .rotate_left(5)
                .wrapping_add(round_function)
                .wrapping_add(hash_e)
                .wrapping_add(0x8F1B_BCDC)
                .wrapping_add(schedule_word);
            hash_e = hash_d;
            hash_d = hash_c;
            hash_c = hash_b.rotate_left(30);
            hash_b = hash_a;
            hash_a = temp;
        }
        for &schedule_word in &message_schedule[60..80] {
            let round_function: u32 = hash_b ^ hash_c ^ hash_d;
            let temp: u32 = hash_a
                .rotate_left(5)
                .wrapping_add(round_function)
                .wrapping_add(hash_e)
                .wrapping_add(0xCA62_C1D6)
                .wrapping_add(schedule_word);
            hash_e = hash_d;
            hash_d = hash_c;
            hash_c = hash_b.rotate_left(30);
            hash_b = hash_a;
            hash_a = temp;
        }
        hash_state[0] = hash_state[0].wrapping_add(hash_a);
        hash_state[1] = hash_state[1].wrapping_add(hash_b);
        hash_state[2] = hash_state[2].wrapping_add(hash_c);
        hash_state[3] = hash_state[3].wrapping_add(hash_d);
        hash_state[4] = hash_state[4].wrapping_add(hash_e);
    }

    /// Calculates the SHA-1 hash of the input data.
    ///
    /// This function implements the SHA-1 cryptographic hash algorithm according to RFC 3174.
    /// It processes the input data in 512-bit (64-byte) blocks without heap allocation and
    /// produces a 160-bit (20-byte) hash.
    ///
    /// # Arguments
    ///
    /// - `D` - The input data to be hashed, which requires the `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// A 20-byte array representing the SHA-1 hash of the input data.
    pub fn sha1<D>(data: D) -> [u8; 20]
    where
        D: AsRef<[u8]>,
    {
        let data_ref: &[u8] = data.as_ref();
        let mut hash_state: [u32; 5] = HASH_STATE;
        let original_size_bits: u64 = (data_ref.len() as u64).wrapping_mul(8);
        let (blocks, remainder): (&[[u8; 64]], &[u8]) = data_ref.as_chunks::<64>();
        for block in blocks {
            Self::sha1_compress_block(&mut hash_state, block);
        }
        let mut final_block: [u8; 64] = [0u8; 64];
        let rem_len: usize = remainder.len();
        final_block[..rem_len].copy_from_slice(remainder);
        final_block[rem_len] = 0x80;
        if rem_len >= 56 {
            Self::sha1_compress_block(&mut hash_state, &final_block);
            final_block = [0u8; 64];
        }
        final_block[56..64].copy_from_slice(&original_size_bits.to_be_bytes());
        Self::sha1_compress_block(&mut hash_state, &final_block);
        let mut result: [u8; 20] = [0u8; 20];
        for (state_index, &state_value) in hash_state.iter().enumerate() {
            result[state_index * 4..(state_index + 1) * 4]
                .copy_from_slice(&state_value.to_be_bytes());
        }
        result
    }

    /// Generates a WebSocket accept key from the client-provided key, returning an `Option<String>`.
    ///
    /// # Arguments
    ///
    /// - `K` - The client-provided key (typically from the `Sec-WebSocket-Key` header), which
    ///   requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - An optional string representing the generated WebSocket accept key (typically for the `Sec-WebSocket-Accept` header).
    #[inline(always)]
    pub fn try_generate_accept_key<K>(key: K) -> Option<String>
    where
        K: AsRef<str>,
    {
        let key_bytes: &[u8] = key.as_ref().as_bytes();
        if key_bytes.len() != 24
            || key_bytes[22] != WS_KEY_PAD_BYTE
            || key_bytes[23] != WS_KEY_PAD_BYTE
        {
            return None;
        }
        if !key_bytes[..22].iter().all(|byte: &u8| {
            byte.is_ascii_alphanumeric() || *byte == WS_KEY_PLUS_BYTE || *byte == WS_KEY_SLASH_BYTE
        }) {
            return None;
        }
        let mut data: [u8; 60] = [0u8; 60];
        data[..24].copy_from_slice(key_bytes);
        data[24..].copy_from_slice(GUID);
        let hash: [u8; 20] = Self::sha1(data);
        Self::try_base64_encode(hash)
    }

    /// Generates a WebSocket accept key from the client-provided key.
    ///
    /// This function is used during the WebSocket handshake to validate the client's request.
    /// It concatenates the client's key with a specific GUID, calculates the SHA-1 hash of the result,
    /// and then encodes the hash in base64.
    ///
    /// # Arguments
    ///
    /// - `K` - The client-provided key (typically from the `Sec-WebSocket-Key` header), which
    ///   requires the `AsRef<str>` bound.
    ///
    /// # Returns
    ///
    /// - `String` - The generated WebSocket accept key (typically for the `Sec-WebSocket-Accept` header).
    #[inline(always)]
    pub fn generate_accept_key<K>(key: K) -> String
    where
        K: AsRef<str>,
    {
        let key_bytes: &[u8] = key.as_ref().as_bytes();
        if key_bytes.len() <= 24 {
            let mut data: [u8; 60] = [0u8; 60];
            let key_len: usize = key_bytes.len();
            data[..key_len].copy_from_slice(key_bytes);
            data[key_len..key_len + GUID.len()].copy_from_slice(GUID);
            let hash: [u8; 20] = Self::sha1(&data[..key_len + GUID.len()]);
            return Self::base64_encode(hash);
        }
        let mut data: Vec<u8> = Vec::with_capacity(key_bytes.len() + GUID.len());
        data.extend_from_slice(key_bytes);
        data.extend_from_slice(GUID);
        let hash: [u8; 20] = Self::sha1(&data);
        Self::base64_encode(hash)
    }

    /// Encodes the input data as a base64 string, returning an `Option<String>`.
    ///
    /// Uses 12-to-16 byte SIMD vectorization (ARM64 NEON `vqtbl4q_u8` / x86_64 SSE2) and
    /// direct uninitialized buffer writes to avoid per-byte bounds checks.
    ///
    /// # Arguments
    ///
    /// - `D` - The data to encode in base64, which requires the `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - An optional string with the base64 encoded representation of the input data.
    pub fn try_base64_encode<D>(data: D) -> Option<String>
    where
        D: AsRef<[u8]>,
    {
        let data_ref: &[u8] = data.as_ref();
        let len: usize = data_ref.len();
        let out_len: usize = len.div_ceil(3) * 4;
        let mut encoded_data: Vec<u8> = Vec::with_capacity(out_len);
        let src_ptr: *const u8 = data_ref.as_ptr();
        let dst_ptr: *mut u8 = encoded_data.as_mut_ptr();
        let mut in_idx: usize = 0;
        let mut out_idx: usize = 0;
        // SAFETY: `encoded_data` has capacity `out_len`, every SIMD read stays within `0..len`,
        // every write stays within `0..out_len`, and all written bytes are valid ASCII Base64.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            if len >= 16 {
                let shuf: uint8x16_t = vld1q_u8(WS_BASE64_SHUFFLE_NEON.as_ptr());
                let lut_ptr: *const u8 = BASE64_CHARSET_TABLE.as_ptr();
                let tbl: uint8x16x4_t = uint8x16x4_t(
                    vld1q_u8(lut_ptr),
                    vld1q_u8(lut_ptr.add(16)),
                    vld1q_u8(lut_ptr.add(32)),
                    vld1q_u8(lut_ptr.add(48)),
                );
                let mask_a: uint32x4_t = vdupq_n_u32(0x0000_003F);
                let mask_b: uint32x4_t = vdupq_n_u32(0x0000_3F00);
                let mask_c: uint32x4_t = vdupq_n_u32(0x003F_0000);
                let mask_d: uint32x4_t = vdupq_n_u32(0x3F00_0000);
                while in_idx + 16 <= len {
                    let raw: uint8x16_t = vld1q_u8(src_ptr.add(in_idx));
                    let w: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuf));
                    let a: uint32x4_t = vandq_u32(vshrq_n_u32::<10>(w), mask_a);
                    let b: uint32x4_t = vandq_u32(vshlq_n_u32::<4>(w), mask_b);
                    let c: uint32x4_t = vandq_u32(vshrq_n_u32::<6>(w), mask_c);
                    let d: uint32x4_t = vandq_u32(vshlq_n_u32::<8>(w), mask_d);
                    let indices: uint8x16_t =
                        vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(a, b), vorrq_u32(c, d)));
                    vst1q_u8(dst_ptr.add(out_idx), vqtbl4q_u8(tbl, indices));
                    in_idx += 12;
                    out_idx += 16;
                }
            }
            #[cfg(target_arch = "x86_64")]
            if len >= 16 {
                let m_a: __m128i = _mm_set1_epi32(0x0000_003F);
                let m_b0: __m128i = _mm_set1_epi32(0x0000_0003);
                let m_b1: __m128i = _mm_set1_epi32(0x0000_F000u32 as i32);
                let m_c0: __m128i = _mm_set1_epi32(0x0000_0F00);
                let m_c1: __m128i = _mm_set1_epi32(0x00C0_0000u32 as i32);
                let m_d: __m128i = _mm_set1_epi32(0x003F_0000);
                let v25: __m128i = _mm_set1_epi8(25);
                let v51: __m128i = _mm_set1_epi8(51);
                let v62: __m128i = _mm_set1_epi8(62);
                let v63: __m128i = _mm_set1_epi8(63);
                let off_base: __m128i = _mm_set1_epi8(65);
                let off_lo: __m128i = _mm_set1_epi8(6);
                let off_dig: __m128i = _mm_set1_epi8(-75);
                let off_plus: __m128i = _mm_set1_epi8(-15);
                let off_slash: __m128i = _mm_set1_epi8(-12);
                while in_idx + 16 <= len {
                    let p: *const u8 = src_ptr.add(in_idx);
                    let w0: i32 = ptr::read_unaligned(p.cast::<i32>());
                    let w1: i32 = ptr::read_unaligned(p.add(3).cast::<i32>());
                    let w2: i32 = ptr::read_unaligned(p.add(6).cast::<i32>());
                    let w3: i32 = ptr::read_unaligned(p.add(9).cast::<i32>());
                    let v: __m128i = _mm_set_epi32(w3, w2, w1, w0);
                    let a: __m128i = _mm_and_si128(_mm_srli_epi32::<2>(v), m_a);
                    let b: __m128i = _mm_or_si128(
                        _mm_slli_epi32::<12>(_mm_and_si128(v, m_b0)),
                        _mm_srli_epi32::<4>(_mm_and_si128(v, m_b1)),
                    );
                    let c: __m128i = _mm_or_si128(
                        _mm_slli_epi32::<10>(_mm_and_si128(v, m_c0)),
                        _mm_srli_epi32::<6>(_mm_and_si128(v, m_c1)),
                    );
                    let d: __m128i = _mm_slli_epi32::<8>(_mm_and_si128(v, m_d));
                    let idx: __m128i = _mm_or_si128(_mm_or_si128(a, b), _mm_or_si128(c, d));
                    let mut ascii: __m128i = _mm_add_epi8(idx, off_base);
                    ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v25), off_lo));
                    ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v51), off_dig));
                    ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v62), off_plus));
                    ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v63), off_slash));
                    _mm_storeu_si128(dst_ptr.add(out_idx).cast::<__m128i>(), ascii);
                    in_idx += 12;
                    out_idx += 16;
                }
            }
            while in_idx + 3 <= len {
                let b0: usize = usize::from(*src_ptr.add(in_idx));
                let b1: usize = usize::from(*src_ptr.add(in_idx + 1));
                let b2: usize = usize::from(*src_ptr.add(in_idx + 2));
                *dst_ptr.add(out_idx) = BASE64_CHARSET_TABLE[b0 >> 2];
                *dst_ptr.add(out_idx + 1) = BASE64_CHARSET_TABLE[((b0 & 0b11) << 4) | (b1 >> 4)];
                *dst_ptr.add(out_idx + 2) = BASE64_CHARSET_TABLE[((b1 & 0b1111) << 2) | (b2 >> 6)];
                *dst_ptr.add(out_idx + 3) = BASE64_CHARSET_TABLE[b2 & 0b11_1111];
                in_idx += 3;
                out_idx += 4;
            }
            let pad: u8 = EQUAL_BYTES[0];
            let rem: usize = len - in_idx;
            if rem == 1 {
                let b0: usize = usize::from(*src_ptr.add(in_idx));
                *dst_ptr.add(out_idx) = BASE64_CHARSET_TABLE[b0 >> 2];
                *dst_ptr.add(out_idx + 1) = BASE64_CHARSET_TABLE[(b0 & 0b11) << 4];
                *dst_ptr.add(out_idx + 2) = pad;
                *dst_ptr.add(out_idx + 3) = pad;
            } else if rem == 2 {
                let b0: usize = usize::from(*src_ptr.add(in_idx));
                let b1: usize = usize::from(*src_ptr.add(in_idx + 1));
                *dst_ptr.add(out_idx) = BASE64_CHARSET_TABLE[b0 >> 2];
                *dst_ptr.add(out_idx + 1) = BASE64_CHARSET_TABLE[((b0 & 0b11) << 4) | (b1 >> 4)];
                *dst_ptr.add(out_idx + 2) = BASE64_CHARSET_TABLE[(b1 & 0b1111) << 2];
                *dst_ptr.add(out_idx + 3) = pad;
            }
            encoded_data.set_len(out_len);
            Some(String::from_utf8_unchecked(encoded_data))
        }
    }

    /// Encodes the input data as a base64 string.
    ///
    /// # Arguments
    ///
    /// - `D` - The data to encode in base64, which requires the `AsRef<[u8]>` bound.
    ///
    /// # Returns
    ///
    /// - `String` - A string with the base64 encoded representation of the input data.
    ///
    /// # Panics
    ///
    /// This function will panic if the input data cannot be converted to a UTF-8 string.
    #[inline(always)]
    pub fn base64_encode<D>(data: D) -> String
    where
        D: AsRef<[u8]>,
    {
        Self::try_base64_encode(data).unwrap()
    }

    /// Checks if the opcode is a continuation frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Continuation`, otherwise `false`.
    #[inline(always)]
    pub fn is_continuation_opcode(&self) -> bool {
        self.get_opcode().is_continuation()
    }

    /// Checks if the opcode is a text frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Text`, otherwise `false`.
    #[inline(always)]
    pub fn is_text_opcode(&self) -> bool {
        self.get_opcode().is_text()
    }

    /// Checks if the opcode is a binary frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Binary`, otherwise `false`.
    #[inline(always)]
    pub fn is_binary_opcode(&self) -> bool {
        self.get_opcode().is_binary()
    }

    /// Checks if the opcode is a close frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Close`, otherwise `false`.
    #[inline(always)]
    pub fn is_close_opcode(&self) -> bool {
        self.get_opcode().is_close()
    }

    /// Checks if the opcode is a ping frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Ping`, otherwise `false`.
    #[inline(always)]
    pub fn is_ping_opcode(&self) -> bool {
        self.get_opcode().is_ping()
    }

    /// Checks if the opcode is a pong frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Pong`, otherwise `false`.
    #[inline(always)]
    pub fn is_pong_opcode(&self) -> bool {
        self.get_opcode().is_pong()
    }

    /// Checks if the opcode is a reserved frame.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the opcode is `Reserved(_)`, otherwise `false`.
    #[inline(always)]
    pub fn is_reserved_opcode(&self) -> bool {
        self.get_opcode().is_reserved()
    }
}
