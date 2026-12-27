use super::*;

/// Returns the lazily initialized 8-bit RFC 7541 Huffman decode tables.
///
/// # Returns
///
/// - `&'static [[u16; 256]]` - The flat table slice rooted at index `0`.
pub(crate) fn huffman_tables() -> &'static [[u16; 256]] {
    HUFFMAN_DECODE_TABLES
        .get_or_init(build_huffman_tables)
        .as_slice()
}

/// Builds the 8-bit prefix lookup tables from the RFC 7541 Appendix B codes.
///
/// # Returns
///
/// - `Vec<[u16; 256]>` - The root and child lookup tables.
fn build_huffman_tables() -> Vec<[u16; 256]> {
    let mut nodes: Vec<HuffmanTrieNode> = vec![HuffmanTrieNode {
        left: u16::MAX,
        right: u16::MAX,
        sym: u16::MAX,
    }];
    for sym in 0..256usize {
        let code: u32 = HUFFMAN_CODES[sym];
        let bits: u8 = HUFFMAN_LENGTHS[sym];
        let mut cur: usize = 0;
        for shift in (0..bits).rev() {
            let bit: u32 = (code >> shift) & 1;
            let next: u16 = if bit == 0 {
                nodes[cur].left
            } else {
                nodes[cur].right
            };
            if next == u16::MAX {
                let idx: u16 = nodes.len() as u16;
                nodes.push(HuffmanTrieNode {
                    left: u16::MAX,
                    right: u16::MAX,
                    sym: u16::MAX,
                });
                if bit == 0 {
                    nodes[cur].left = idx;
                } else {
                    nodes[cur].right = idx;
                }
                cur = idx as usize;
            } else {
                cur = next as usize;
            }
        }
        nodes[cur].sym = sym as u16;
    }
    let mut tables: Vec<[u16; 256]> = Vec::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    tables.push([HUFFMAN_INVALID; 256]);
    queue.push_back((0, 0));
    while let Some((root_node, table_idx)) = queue.pop_front() {
        for byte_val in 0..256usize {
            let mut cur: usize = root_node;
            let mut entry: u16 = HUFFMAN_INVALID;
            let mut reached_leaf: bool = false;
            for step in 0..8u16 {
                let bit: usize = (byte_val >> (7 - step)) & 1;
                let next: u16 = if bit == 0 {
                    nodes[cur].left
                } else {
                    nodes[cur].right
                };
                if next == u16::MAX {
                    entry = HUFFMAN_INVALID;
                    reached_leaf = true;
                    break;
                }
                cur = next as usize;
                if nodes[cur].sym != u16::MAX {
                    entry = ((step + 1) << 8) | nodes[cur].sym;
                    reached_leaf = true;
                    break;
                }
            }
            if !reached_leaf {
                let next_idx: u16 = tables.len() as u16;
                tables.push([HUFFMAN_INVALID; 256]);
                queue.push_back((cur, next_idx as usize));
                entry = HUFFMAN_BRANCH_FLAG | (next_idx << 8);
            }
            tables[table_idx][byte_val] = entry;
        }
    }
    tables
}

/// Returns the lazily initialized 12-bit 2-symbol RFC 7541 Huffman root lookup table.
///
/// # Arguments
///
/// - `&[[u16; 256]]` - Preloaded 8-bit Huffman decode tables.
///
/// # Returns
///
/// - `&'static [u32; 4096]` - Flat 12-bit root table decoding up to two symbols per lookup.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn huffman_root_12(tables: &[[u16; 256]]) -> &'static [u32; 4096] {
    HUFFMAN_ROOT_12.get_or_init(|| build_huffman_root_12(tables))
}

/// Decodes one RFC 7541 Huffman symbol whose bit length fits within `12` lookahead bits.
///
/// # Arguments
///
/// - `usize` - 12-bit lookahead value in `0..4096`.
/// - `&[[u16; 256]]` - Preloaded 8-bit Huffman decode tables.
///
/// # Returns
///
/// - `Option<(u8, u32)>` - `(symbol, bit_length)` when the code length is `<= 12` bits.
fn decode_one_huffman_12(val: usize, tables: &[[u16; 256]]) -> Option<(u8, u32)> {
    let e0: u16 = tables[0][(val >> 4) & 0xFF];
    if (e0 & HUFFMAN_BRANCH_FLAG) == 0 {
        return Some((e0 as u8, u32::from(e0 >> 8)));
    }
    let next_tbl: usize = ((e0 & 0x7F00) >> 8) as usize;
    let e1: u16 = tables[next_tbl][(val & 0x0F) << 4];
    let c1: u32 = u32::from(e1 >> 8);
    if c1 <= 4 {
        return Some((e1 as u8, 8 + c1));
    }
    None
}

/// Builds the 12-bit 2-symbol RFC 7541 Huffman root lookup table (`16 KiB` L1-resident).
///
/// # Arguments
///
/// - `&[[u16; 256]]` - Preloaded 8-bit Huffman decode tables.
///
/// # Returns
///
/// - `Box<[u32; 4096]>` - Packed lookup entries (`count << 24 | bits << 16 | sym1 << 8 | sym0`).
fn build_huffman_root_12(tables: &[[u16; 256]]) -> Box<[u32; 4096]> {
    let mut table: Box<[u32; 4096]> = Box::new([0u32; 4096]);
    for (val, slot) in table.iter_mut().enumerate() {
        let Some((sym0, c0)) = decode_one_huffman_12(val, tables) else {
            continue;
        };
        let rem_bits: u32 = 12 - c0;
        let val2: usize = (val << c0) & 0x0FFF;
        let e1: u16 = tables[0][(val2 >> 4) & 0xFF];
        let c1: u32 = u32::from(e1 >> 8);
        if c1 <= rem_bits {
            *slot = (2u32 << 24) | ((c0 + c1) << 16) | (u32::from(e1 as u8) << 8) | u32::from(sym0);
        } else {
            *slot = (1u32 << 24) | (c0 << 16) | u32::from(sym0);
        }
    }
    table
}

/// Decodes an RFC 7541 Huffman-encoded byte slice into `out`.
///
/// # Arguments
///
/// - `&[u8]` - The Huffman-encoded bytes.
/// - `&mut Vec<u8>` - Destination buffer cleared and filled with decoded bytes.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` on valid Huffman input, or bad request.
#[cfg(test)]
pub(super) fn decode_huffman(input: &[u8], out: &mut Vec<u8>) -> Result<(), RequestError> {
    decode_huffman_with_tables(input, out, huffman_tables())
}

/// Decodes an RFC 7541 Huffman-encoded byte slice into `out` using a preloaded lookup table.
///
/// # Arguments
///
/// - `&[u8]` - The Huffman-encoded bytes.
/// - `&mut Vec<u8>` - Destination buffer cleared and filled with decoded bytes.
/// - `&[[u16; 256]]` - Pre-fetched 8-bit Huffman decode tables.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` on valid Huffman input, or bad request.
#[inline(never)]
pub(crate) fn decode_huffman_with_tables(
    input: &[u8],
    out: &mut Vec<u8>,
    tables: &[[u16; 256]],
) -> Result<(), RequestError> {
    out.clear();
    let input_len: usize = input.len();
    if input_len == 0 {
        return Ok(());
    }
    let max_out: usize = (input_len * 8) / 5 + 2;
    if out.capacity() < max_out {
        out.reserve(max_out);
    }
    let root12: &[u32; 4096] = huffman_root_12(tables);
    let dst: *mut u8 = out.as_mut_ptr();
    let mut out_len: usize = 0;
    let mut bits: u64 = 0;
    let mut avail: u32 = 0;
    let mut pos: usize = 0;
    let mut table_idx: usize = 0;
    loop {
        if avail == 0 && pos + 8 <= input_len {
            bits = u64::from_be_bytes([
                input[pos],
                input[pos + 1],
                input[pos + 2],
                input[pos + 3],
                input[pos + 4],
                input[pos + 5],
                input[pos + 6],
                input[pos + 7],
            ]);
            avail = 64;
            pos += 8;
        } else if avail <= 32 && pos + 4 <= input_len {
            let word: u32 =
                u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
            bits |= u64::from(word) << (32 - avail);
            avail += 32;
            pos += 4;
        } else {
            while avail <= 56 && pos < input_len {
                bits |= (input[pos] as u64) << (56 - avail);
                avail += 8;
                pos += 1;
            }
        }
        if table_idx == 0 {
            while avail >= 12 {
                let entry12: u32 = root12[(bits >> 52) as usize];
                let count: usize = (entry12 >> 24) as usize;
                if count == 0 {
                    break;
                }
                let consumed: u32 = (entry12 >> 16) & 0xFF;
                // SAFETY: Shortest RFC 7541 Huffman code is 5 bits, so `out_len + count < max_out <= out.capacity()`.
                unsafe {
                    ptr::write(dst.add(out_len), entry12 as u8);
                    if count == 2 {
                        ptr::write(dst.add(out_len + 1), (entry12 >> 8) as u8);
                    }
                }
                out_len += count;
                bits <<= consumed;
                avail -= consumed;
            }
            if avail < 12 && pos < input_len {
                continue;
            }
        }
        if avail == 0 {
            break;
        }
        let lookup: usize = (bits >> 56) as usize;
        let entry: u16 = tables[table_idx][lookup];
        if (entry & HUFFMAN_BRANCH_FLAG) == 0 {
            let consumed: u32 = (entry >> 8) as u32;
            if consumed > avail {
                if table_idx != 0 {
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                let pad_mask: u64 = !0u64 << (64 - avail);
                if (bits & pad_mask) != pad_mask {
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                // SAFETY: Every byte in `0..out_len` was initialized below `max_out <= out.capacity()`.
                unsafe {
                    out.set_len(out_len);
                }
                return Ok(());
            }
            // SAFETY: Shortest RFC 7541 Huffman code is 5 bits, so `out_len < (input_len * 8) / 5 + 2 <= out.capacity()`.
            unsafe {
                ptr::write(dst.add(out_len), entry as u8);
            }
            out_len += 1;
            bits <<= consumed;
            avail -= consumed;
            table_idx = 0;
        } else {
            if entry == HUFFMAN_INVALID {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            if avail < 8 {
                if table_idx != 0 {
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                // SAFETY: Every byte in `0..out_len` was initialized below `max_out <= out.capacity()`.
                unsafe {
                    out.set_len(out_len);
                }
                return Ok(());
            }
            table_idx = ((entry & 0x7F00) >> 8) as usize;
            bits <<= 8;
            avail -= 8;
        }
    }
    if table_idx != 0 {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    // SAFETY: Every byte in `0..out_len` was initialized below `max_out <= out.capacity()`.
    unsafe {
        out.set_len(out_len);
    }
    Ok(())
}

/// Decodes a QUIC variable-length integer (RFC 9000 §16).
///
/// # Arguments
///
/// - `&[u8]` - The input slice.
///
/// # Returns
///
/// - `Option<(u64, usize)>` - The decoded value and bytes consumed, or `None` if incomplete.
#[inline(always)]
pub(crate) fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first: u8 = *buf.first()?;
    let tag: u8 = first >> 6;
    let len: usize = 1usize << tag;
    if buf.len() < len {
        return None;
    }
    let val: u64 = match len {
        1 => u64::from(first & 0x3F),
        2 => u64::from(u16::from_be_bytes([first & 0x3F, buf[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3F, buf[1], buf[2], buf[3]])),
        _ => u64::from_be_bytes([
            first & 0x3F,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
    };
    Some((val, len))
}

/// Encodes a QUIC variable-length integer (RFC 9000 §16) into a stack array.
///
/// Encodes a QUIC variable-length integer (RFC 9000 §16) into an uninitialized stack array.
///
/// # Arguments
///
/// - `u64` - The integer value (must be `< 2^62`).
/// - `&mut [MaybeUninit<u8>; 8]` - Uninitialized destination stack byte array.
///
/// # Returns
///
/// - `usize` - Number of encoded bytes initialized in `out` (`1`, `2`, `4`, or `8`).
#[inline(always)]
pub(crate) fn encode_varint_stack(val: u64, out: &mut [MaybeUninit<u8>; 8]) -> usize {
    let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
    if val < 64 {
        out[0].write(val as u8);
        1
    } else if val < 16_384 {
        let bytes: [u8; 2] = ((val as u16) | 0x4000).to_be_bytes();
        // SAFETY: `out` has 8 bytes and `bytes` is 2 non-overlapping bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, 2);
        }
        2
    } else if val < 1_073_741_824 {
        let bytes: [u8; 4] = ((val as u32) | 0x8000_0000).to_be_bytes();
        // SAFETY: `out` has 8 bytes and `bytes` is 4 non-overlapping bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, 4);
        }
        4
    } else {
        let bytes: [u8; 8] = (val | 0xC000_0000_0000_0000).to_be_bytes();
        // SAFETY: `out` has 8 bytes and `bytes` is 8 non-overlapping bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, 8);
        }
        8
    }
}

/// Encodes a QUIC variable-length integer (RFC 9000 §16) into `out`.
///
/// # Arguments
///
/// - `u64` - The integer value (must be `< 2^62`).
/// - `&mut Vec<u8>` - The destination byte buffer.
#[cfg(test)]
#[inline(always)]
pub(crate) fn encode_varint(val: u64, out: &mut Vec<u8>) {
    let mut buf: [MaybeUninit<u8>; 8] = [const { MaybeUninit::uninit() }; 8];
    let len: usize = encode_varint_stack(val, &mut buf);
    // SAFETY: `encode_varint_stack` initialized `0..len` bytes.
    let slice: &[u8] = unsafe { RawCast::uninit_slice_assume_init(&buf, len) };
    out.extend_from_slice(slice);
}

/// Decodes a QPACK/HPACK prefix integer (RFC 7541 §5.1).
///
/// # Arguments
///
/// - `&[u8]` - The input slice starting at the prefix byte.
/// - `u8` - Number of prefix bits (`1..=8`).
///
/// # Returns
///
/// - `Result<(u64, usize), RequestError>` - The decoded integer and bytes consumed.
#[inline(always)]
pub(crate) fn decode_prefix_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), RequestError> {
    let first: u8 = *buf
        .first()
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let max_prefix: u8 = (1u8 << prefix_bits) - 1;
    let initial: u8 = first & max_prefix;
    if initial < max_prefix {
        return Ok((u64::from(initial), 1));
    }
    let mut value: u64 = u64::from(max_prefix);
    let mut shift: u32 = 0;
    let mut idx: usize = 1;
    loop {
        let byte: u8 = *buf
            .get(idx)
            .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
        idx += 1;
        if shift >= 63 {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        value = value
            .checked_add(u64::from(byte & 0x7F) << shift)
            .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
        if (byte & 0x80) == 0 {
            return Ok((value, idx));
        }
        shift += 7;
    }
}

/// Encodes a QPACK prefix integer into `out`.
///
/// # Arguments
///
/// - `u8` - High flag bits to OR into the first byte.
/// - `u8` - Number of prefix bits (`1..=8`).
/// - `u64` - The integer value to encode.
/// - `&mut Vec<u8>` - The destination buffer.
#[inline(always)]
pub(crate) fn encode_prefix_int(flags: u8, prefix_bits: u8, mut val: u64, out: &mut Vec<u8>) {
    let max_prefix: u64 = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(flags | (val as u8));
        return;
    }
    out.push(flags | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Fast 7-bit QPACK string decoder inlining 1-byte uncompressed and Huffman length slicing.
///
/// # Arguments
///
/// - `&'a [u8]` - Input slice starting at the 7-bit string length prefix byte.
/// - `&mut Vec<u8>` - Reusable scratch buffer populated only when Huffman-encoded.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman table reference.
///
/// # Returns
///
/// - `Result<(&'a [u8], bool, usize), RequestError>` - `(raw_slice_when_uncompressed, used_scratch, consumed_bytes)`.
#[inline(always)]
fn decode_qpack_string_7<'a>(
    buf: &'a [u8],
    scratch: &mut Vec<u8>,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a [u8], bool, usize), RequestError> {
    let first: u8 = *buf
        .first()
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let low: u8 = first & 0x7F;
    if low < 127 {
        let end: usize = 1 + usize::from(low);
        let raw: &'a [u8] = buf
            .get(1..end)
            .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
        if (first & 0x80) != 0 {
            let tables: &'static [[u16; 256]] = tables_cache.get_or_insert_with(huffman_tables);
            decode_huffman_with_tables(raw, scratch, tables)?;
            return Ok((&[], true, end));
        }
        return Ok((raw, false, end));
    }
    decode_qpack_string(buf, 7, scratch, tables_cache)
}

/// Decodes a QPACK string literal (raw or Huffman) into a slice or reusable scratch buffer.
///
/// # Arguments
///
/// - `&'a [u8]` - Input slice starting at the string length prefix byte.
/// - `u8` - Number of length prefix bits (`7` for 8-bit string, `3` for literal name).
/// - `&mut Vec<u8>` - Reusable scratch buffer populated only when Huffman-encoded.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman table reference.
///
/// # Returns
///
/// - `Result<(&'a [u8], bool, usize), RequestError>` - `(raw_slice_when_uncompressed, used_scratch, consumed_bytes)`.
#[inline(always)]
fn decode_qpack_string<'a>(
    buf: &'a [u8],
    prefix_bits: u8,
    scratch: &mut Vec<u8>,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a [u8], bool, usize), RequestError> {
    let first: u8 = *buf
        .first()
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let huffman_mask: u8 = 1u8 << prefix_bits;
    let is_huffman: bool = (first & huffman_mask) != 0;
    let (len_u64, int_bytes): (u64, usize) = decode_prefix_int(buf, prefix_bits)?;
    let len: usize =
        usize::try_from(len_u64).map_err(|_| RequestError::HttpRead(HttpStatus::BadRequest))?;
    let end: usize = int_bytes
        .checked_add(len)
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let raw: &'a [u8] = buf
        .get(int_bytes..end)
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    if is_huffman {
        let tables: &'static [[u16; 256]] = tables_cache.get_or_insert_with(huffman_tables);
        decode_huffman_with_tables(raw, scratch, tables)?;
        Ok((&[], true, end))
    } else {
        Ok((raw, false, end))
    }
}

/// Validates a decoded header name token and rejects uppercase bytes (RFC 9114 §4.2).
///
/// # Arguments
///
/// - `&[u8]` - The field name bytes.
///
/// # Returns
///
/// - `Result<&str, RequestError>` - The validated lowercase field name.
#[inline(always)]
pub(crate) fn validate_h3_header_name(bytes: &[u8]) -> Result<&str, RequestError> {
    if bytes.is_empty() {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    for &byte in bytes {
        if !H3_LOWER_TOKEN_TABLE[byte as usize] {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
    }
    // SAFETY: Every byte passed `H3_LOWER_TOKEN_TABLE`, which only accepts ASCII (< 0x80).
    Ok(unsafe { from_utf8_unchecked(bytes) })
}

/// Validates a decoded header value (no NUL/CR/LF/control bytes except HTAB).
///
/// Uses an 8-byte SWAR ASCII fast path to avoid redundant UTF-8 scans on printable ASCII values.
///
/// # Arguments
///
/// - `&[u8]` - The field value bytes.
///
/// # Returns
///
/// - `Result<&str, RequestError>` - The validated UTF-8 header value.
#[inline(always)]
pub(crate) fn validate_h3_header_value(bytes: &[u8]) -> Result<&str, RequestError> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    while idx + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[idx],
            bytes[idx + 1],
            bytes[idx + 2],
            bytes[idx + 3],
            bytes[idx + 4],
            bytes[idx + 5],
            bytes[idx + 6],
            bytes[idx + 7],
        ]);
        let mut bad_mask: u64 = word & PROTOCOL_SWAR_HI_BITS;
        bad_mask |= word.wrapping_sub(PROTOCOL_SWAR_SPACES) & !word & PROTOCOL_SWAR_HI_BITS;
        let xored_del: u64 = word ^ PROTOCOL_SWAR_DEL_MASK;
        bad_mask |=
            xored_del.wrapping_sub(PROTOCOL_SWAR_LO_ONES) & !xored_del & PROTOCOL_SWAR_HI_BITS;
        if bad_mask != 0 {
            break;
        }
        idx += 8;
    }
    let mut has_non_ascii: bool = false;
    while idx < len {
        let byte: u8 = bytes[idx];
        if !(0x20..0x7f).contains(&byte) {
            if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            if byte >= 0x80 {
                has_non_ascii = true;
            }
        }
        idx += 1;
    }
    if has_non_ascii {
        from_utf8(bytes).map_err(|_| RequestError::HttpRead(HttpStatus::BadRequest))
    } else {
        // SAFETY: Every byte in `bytes` was verified to be ASCII (`< 0x80`), which is valid UTF-8.
        Ok(unsafe { from_utf8_unchecked(bytes) })
    }
}

/// Checks whether a header value carries the `100-continue` expectation token.
///
/// # Arguments
///
/// - `&str` - The `expect` header value.
///
/// # Returns
///
/// - `bool` - `true` when the value names `100-continue`.
fn value_has_continue_expectation(value: &str) -> bool {
    contains_continue_member(value.as_bytes())
}

/// Decodes a QPACK request header block directly into `request` and `target` in place.
///
/// Requires static-table-only encoding (`Required Insert Count == 0`), matching the
/// server's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`.
///
/// # Arguments
///
/// - `&[u8]` - The `HEADERS` frame payload bytes.
/// - `&RequestConfig` - Security limits for path, headers and body size.
/// - `&mut Request` - The pooled framework request to populate in place.
/// - `&mut String` - The pooled target buffer to populate with the raw `:path`.
///
/// # Returns
///
/// - `Result<H3DecodedRequestMeta, RequestError>` - Extracted framing metadata or protocol error.
#[cfg(test)]
pub(crate) fn decode_qpack_request(
    payload: &[u8],
    config: &RequestConfig,
    request: &mut Request,
    target: &mut String,
) -> Result<H3DecodedRequestMeta, RequestError> {
    let mut name_scratch: Vec<u8> = Vec::new();
    let mut val_scratch: Vec<u8> = Vec::new();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    decode_qpack_request_with_scratch(
        payload,
        config,
        (request, target, &mut local_pool),
        (&mut name_scratch, &mut val_scratch),
    )
}

/// Decodes a QPACK request header block using caller-owned reusable scratch buffers and local header pool.
///
/// # Arguments
///
/// - `&[u8]` - The `HEADERS` frame payload bytes.
/// - `&RequestConfig` - Security limits for path, headers and body size.
/// - `H3DecodeDest<'_>` - Destination request, target buffer, and connection-local header pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable Huffman name and value scratch buffers.
///
/// # Returns
///
/// - `Result<H3DecodedRequestMeta, RequestError>` - Extracted framing metadata or protocol error.
#[cfg(test)]
pub(crate) fn decode_qpack_request_with_scratch(
    payload: &[u8],
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
) -> Result<H3DecodedRequestMeta, RequestError> {
    let mut last_valid_authority: String = String::new();
    decode_qpack_request_cached(
        payload,
        config,
        dest,
        huffman_scratch,
        &mut last_valid_authority,
    )
}

/// Decodes a QPACK request header block using reusable scratch buffers, local header pool, and cached valid authority.
///
/// # Arguments
///
/// - `&[u8]` - The `HEADERS` frame payload bytes.
/// - `&RequestConfig` - Security limits for path, headers and body size.
/// - `H3DecodeDest<'_>` - Destination request, target buffer, and connection-local header pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable Huffman name and value scratch buffers.
/// - `&mut String` - Connection-local last validated `:authority` value.
///
/// # Returns
///
/// - `Result<H3DecodedRequestMeta, RequestError>` - Extracted framing metadata or protocol error.
pub(crate) fn decode_qpack_request_cached(
    payload: &[u8],
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    last_valid_authority: &mut String,
) -> Result<H3DecodedRequestMeta, RequestError> {
    let mut raw_cache: StackBuf<u8, 64> = StackBuf::new();
    decode_qpack_request_cached_raw(
        payload,
        config,
        dest,
        huffman_scratch,
        last_valid_authority,
        &mut raw_cache,
    )
}

/// Constructs an empty per-connection QPACK Huffman decode cache.
///
/// # Returns
///
/// - `H3HuffmanCache` - Zeroed direct-mapped cache ready for reuse across requests.
pub(crate) fn new_h3_huffman_cache() -> H3HuffmanCache {
    H3HuffmanCache {
        entries: [H3HuffmanCacheEntry {
            raw: [0; H3_HUFFMAN_CACHE_RAW_CAP],
            dec: [0; H3_HUFFMAN_CACHE_DEC_CAP],
            raw_len: 0,
            dec_len: 0,
            is_lower_name: false,
        }; H3_HUFFMAN_CACHE_SLOTS],
    }
}

/// Computes the direct-mapped [`H3HuffmanCache`] slot index for a non-empty Huffman byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty Huffman-encoded wire bytes.
///
/// # Returns
///
/// - `usize` - Slot index in `0..H3_HUFFMAN_CACHE_SLOTS`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn h3_huffman_cache_slot(raw: &[u8]) -> usize {
    let len: usize = raw.len();
    let mix: usize = usize::from(raw[0]).wrapping_mul(31)
        ^ (usize::from(raw[len >> 1]).wrapping_mul(17))
        ^ usize::from(raw[len - 1])
        ^ len;
    mix & (H3_HUFFMAN_CACHE_SLOTS - 1)
}

/// Outlined Huffman cache-miss fallback for short 7-bit QPACK header values (`low < 127`).
///
/// # Arguments
///
/// - `&'a [u8]` - Huffman-encoded header value bytes.
/// - `usize` - End byte offset inside the parent QPACK buffer.
/// - `&'a mut Vec<u8>` - Reusable scratch buffer populated on Huffman decode.
/// - `&mut H3HuffmanCache` - Per-connection direct-mapped Huffman decode cache.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman lookup tables.
///
/// # Returns
///
/// - `Result<(&'a str, usize), RequestError>` - Validated header value slice and consumed wire bytes.
#[inline(never)]
fn decode_qpack_value_7_huffman_miss<'a>(
    raw: &'a [u8],
    end: usize,
    scratch: &'a mut Vec<u8>,
    cache: &mut H3HuffmanCache,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a str, usize), RequestError> {
    let tables: &'static [[u16; 256]] = tables_cache.get_or_insert_with(huffman_tables);
    decode_huffman_with_tables(raw, scratch, tables)?;
    let val_str: &'a str = validate_h3_header_value(scratch.as_slice())?;
    let len: usize = raw.len();
    if len > 0 && len <= H3_HUFFMAN_CACHE_RAW_CAP {
        let dec_bytes: &[u8] = val_str.as_bytes();
        if dec_bytes.len() <= H3_HUFFMAN_CACHE_DEC_CAP {
            let slot: usize = h3_huffman_cache_slot(raw);
            let entry: &mut H3HuffmanCacheEntry = &mut cache.entries[slot];
            entry.raw[..len].copy_from_slice(raw);
            entry.dec[..dec_bytes.len()].copy_from_slice(dec_bytes);
            entry.raw_len = len as u8;
            entry.dec_len = dec_bytes.len() as u8;
            entry.is_lower_name = false;
        }
    }
    Ok((val_str, end))
}

/// Outlined fallback for long 7-bit QPACK header value strings (`low == 127`).
///
/// # Arguments
///
/// - `&'a [u8]` - Input slice starting at the 7-bit string length prefix byte.
/// - `&'a mut Vec<u8>` - Reusable scratch buffer populated on Huffman decode.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman lookup tables.
///
/// # Returns
///
/// - `Result<(&'a str, usize), RequestError>` - Validated header value slice and consumed wire bytes.
#[inline(never)]
fn decode_qpack_value_7_long<'a>(
    buf: &'a [u8],
    scratch: &'a mut Vec<u8>,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a str, usize), RequestError> {
    let (raw_val, used_scratch, val_consumed): (&'a [u8], bool, usize) =
        decode_qpack_string(buf, 7, scratch, tables_cache)?;
    let val_bytes: &'a [u8] = if used_scratch {
        scratch.as_slice()
    } else {
        raw_val
    };
    let val_str: &'a str = validate_h3_header_value(val_bytes)?;
    Ok((val_str, val_consumed))
}

/// Decodes and validates a 7-bit QPACK header value string using `huffman_cache` on repeated
/// Huffman wire bytes, bypassing both Huffman decoding and header-value validation on hits.
///
/// # Arguments
///
/// - `&'a [u8]` - Input slice starting at the 7-bit string length prefix byte.
/// - `&'a mut Vec<u8>` - Reusable scratch buffer populated on Huffman cache misses.
/// - `&'a mut H3HuffmanCache` - Per-connection direct-mapped Huffman decode cache.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman lookup tables.
///
/// # Returns
///
/// - `Result<(&'a str, usize), RequestError>` - Validated header value slice and consumed wire bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn decode_qpack_value_7_cached<'a>(
    buf: &'a [u8],
    scratch: &'a mut Vec<u8>,
    cache: &'a mut H3HuffmanCache,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a str, usize), RequestError> {
    let first: u8 = *buf
        .first()
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let low: u8 = first & 0x7F;
    if low < 127 {
        let len: usize = usize::from(low);
        let end: usize = 1 + len;
        let raw: &'a [u8] = buf
            .get(1..end)
            .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
        if (first & 0x80) == 0 {
            let val_str: &'a str = validate_h3_header_value(raw)?;
            return Ok((val_str, end));
        }
        if len > 0 && len <= H3_HUFFMAN_CACHE_RAW_CAP {
            let slot: usize = h3_huffman_cache_slot(raw);
            let is_hit: bool = usize::from(cache.entries[slot].raw_len) == len
                && &cache.entries[slot].raw[..len] == raw;
            if is_hit {
                let entry: &H3HuffmanCacheEntry = &cache.entries[slot];
                let dec_len: usize = usize::from(entry.dec_len);
                // SAFETY: Cached entry bytes passed `validate_h3_header_value` before insertion.
                let cached: &'a str = unsafe { from_utf8_unchecked(&entry.dec[..dec_len]) };
                return Ok((cached, end));
            }
        }
        return decode_qpack_value_7_huffman_miss(raw, end, scratch, cache, tables_cache);
    }
    decode_qpack_value_7_long(buf, scratch, tables_cache)
}

/// Outlined Huffman cache-miss fallback for [`decode_qpack_name_3_cached`].
///
/// # Arguments
///
/// - `&'a [u8]` - Huffman-encoded header name bytes.
/// - `usize` - End byte offset inside the parent QPACK buffer.
/// - `&'a mut Vec<u8>` - Reusable scratch buffer populated on Huffman decode.
/// - `&mut H3HuffmanCache` - Per-connection direct-mapped Huffman decode cache.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman lookup tables.
///
/// # Returns
///
/// - `Result<(&'a str, usize), RequestError>` - Validated header name slice and consumed wire bytes.
#[inline(never)]
fn decode_qpack_name_3_miss<'a>(
    raw: &'a [u8],
    end: usize,
    scratch: &'a mut Vec<u8>,
    cache: &mut H3HuffmanCache,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a str, usize), RequestError> {
    let tables: &'static [[u16; 256]] = tables_cache.get_or_insert_with(huffman_tables);
    decode_huffman_with_tables(raw, scratch, tables)?;
    let decoded: &'a [u8] = scratch.as_slice();
    if decoded.starts_with(b":") {
        let name_str: &'a str =
            from_utf8(decoded).map_err(|_| RequestError::HttpRead(HttpStatus::BadRequest))?;
        return Ok((name_str, end));
    }
    let name_str: &'a str = validate_h3_header_name(decoded)?;
    let len: usize = raw.len();
    if len <= H3_HUFFMAN_CACHE_RAW_CAP {
        let dec_bytes: &[u8] = name_str.as_bytes();
        if dec_bytes.len() <= H3_HUFFMAN_CACHE_DEC_CAP {
            let slot: usize = h3_huffman_cache_slot(raw);
            let entry: &mut H3HuffmanCacheEntry = &mut cache.entries[slot];
            entry.raw[..len].copy_from_slice(raw);
            entry.dec[..dec_bytes.len()].copy_from_slice(dec_bytes);
            entry.raw_len = len as u8;
            entry.dec_len = dec_bytes.len() as u8;
            entry.is_lower_name = true;
        }
    }
    Ok((name_str, end))
}

/// Decodes and validates a 3-bit QPACK literal header name string using `huffman_cache` on repeated
/// Huffman wire bytes, writing cached lowercase names into `name_buf` so `cache` is immediately reusable.
///
/// # Arguments
///
/// - `&'a [u8]` - Input slice starting at the 3-bit string length prefix byte.
/// - `&'a mut Vec<u8>` - Reusable scratch buffer populated on Huffman cache misses.
/// - `&'a mut StackBuf<u8, H3_HUFFMAN_CACHE_DEC_CAP>` - Stack buffer receiving cached lowercase names.
/// - `&mut H3HuffmanCache` - Per-connection direct-mapped Huffman decode cache.
/// - `&mut Option<&'static [[u16; 256]]>` - Lazily cached Huffman lookup tables.
///
/// # Returns
///
/// - `Result<(&'a str, usize), RequestError>` - Validated header name slice and consumed wire bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn decode_qpack_name_3_cached<'a>(
    buf: &'a [u8],
    scratch: &'a mut Vec<u8>,
    name_buf: &'a mut StackBuf<u8, H3_HUFFMAN_CACHE_DEC_CAP>,
    cache: &mut H3HuffmanCache,
    tables_cache: &mut Option<&'static [[u16; 256]]>,
) -> Result<(&'a str, usize), RequestError> {
    let first: u8 = *buf
        .first()
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let is_huffman: bool = (first & 0x08) != 0;
    let low: u8 = first & 0x07;
    let (len, int_bytes): (usize, usize) = if low < 7 {
        (usize::from(low), 1)
    } else if let Some(&next) = buf.get(1)
        && next < 0x80
    {
        (7 + usize::from(next), 2)
    } else {
        let (len_u64, consumed): (u64, usize) = decode_prefix_int(buf, 3)?;
        let parsed: usize = len_u64.min(usize::MAX as u64) as usize;
        (parsed, consumed)
    };
    let end: usize = int_bytes
        .checked_add(len)
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let raw: &'a [u8] = buf
        .get(int_bytes..end)
        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    if !is_huffman {
        let name_str: &'a str = if raw.starts_with(b":") {
            from_utf8(raw).map_err(|_| RequestError::HttpRead(HttpStatus::BadRequest))?
        } else {
            validate_h3_header_name(raw)?
        };
        return Ok((name_str, end));
    }
    if len > 0 && len <= H3_HUFFMAN_CACHE_RAW_CAP {
        let slot: usize = h3_huffman_cache_slot(raw);
        let entry: &H3HuffmanCacheEntry = &cache.entries[slot];
        if entry.is_lower_name && usize::from(entry.raw_len) == len && &entry.raw[..len] == raw {
            let dec_len: usize = usize::from(entry.dec_len);
            name_buf.clear();
            let _: bool = name_buf.try_extend_from_slice(&entry.dec[..dec_len]);
            // SAFETY: Cached entry bytes passed `validate_h3_header_name` before insertion.
            let cached: &'a str = unsafe { from_utf8_unchecked(name_buf.as_slice()) };
            return Ok((cached, end));
        }
    }
    decode_qpack_name_3_miss(raw, end, scratch, cache, tables_cache)
}

/// Outlined parser for fallback QPACK `:method` pseudo-header values.
///
/// # Arguments
///
/// - `&str` - Decoded `:method` header value.
/// - `bool` - Whether the entry came directly from the RFC 9204 static table.
///
/// # Returns
///
/// - `Result<Method, RequestError>` - Parsed [`Method`], or `400 Bad Request`.
#[inline(never)]
fn parse_qpack_method_value(
    val_slice: &str,
    is_static_indexed: bool,
) -> Result<Method, RequestError> {
    if !is_static_indexed
        && !val_slice
            .bytes()
            .all(|byte: u8| H3_TOKEN_TABLE[byte as usize])
    {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    Ok(match val_slice.as_bytes() {
        WIRE_METHOD_GET => Method::Get,
        WIRE_METHOD_POST => Method::Post,
        WIRE_METHOD_PUT => Method::Put,
        WIRE_METHOD_DELETE => Method::Delete,
        WIRE_METHOD_HEAD => Method::Head,
        WIRE_METHOD_OPTIONS => Method::Options,
        WIRE_METHOD_PATCH => Method::Patch,
        WIRE_METHOD_CONNECT => Method::Connect,
        WIRE_METHOD_TRACE => Method::Trace,
        _ => Method::Unknown(val_slice.to_owned()),
    })
}

/// Outlined validation for special QPACK regular headers (`te`, `host`, `expect`, `content-length`, and forbidden connection headers).
///
/// # Arguments
///
/// - `&str` - Lowercase regular header name.
/// - `&str` - Decoded header value.
/// - `&str` - Cached last validated `:authority` value.
/// - `(bool, bool)` - `(has_authority, authority_matches_cached)`.
/// - `usize` - Maximum permitted request body size.
/// - `QpackHostState<'_>` - Host tracking state.
/// - `(&mut Option<usize>, &mut bool)` - Declared content-length and expect-continue flags.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when valid, or protocol error.
#[inline(never)]
fn validate_qpack_special_regular(
    name_slice: &str,
    val_slice: &str,
    cached_authority: &str,
    auth_flags: (bool, bool),
    max_body_size: usize,
    host_state: QpackHostState<'_>,
    body_flags: (&mut Option<usize>, &mut bool),
) -> Result<(), RequestError> {
    let (has_authority, authority_matches_cached): (bool, bool) = auth_flags;
    let (has_host, host_matches_cached, host_buf, host_owned): QpackHostState<'_> = host_state;
    let (declared_content_length, expect_continue): (&mut Option<usize>, &mut bool) = body_flags;
    match name_slice.len() {
        2 if name_slice == TE => {
            if !val_slice.eq_ignore_ascii_case(HTTP_TE_TRAILERS) {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
        }
        4 if name_slice == HOST => {
            if *has_host {
                return Err(RequestError::HttpRead(HttpStatus::BadRequest));
            }
            *has_host = true;
            if !cached_authority.is_empty()
                && (!has_authority || authority_matches_cached)
                && val_slice == cached_authority
            {
                *host_matches_cached = true;
            } else {
                let bytes: &[u8] = val_slice.as_bytes();
                if !host_buf.try_extend_from_slice(bytes) {
                    *host_owned = Some(val_slice.to_owned());
                }
            }
        }
        6 if name_slice == EXPECT => {
            if value_has_continue_expectation(val_slice) {
                *expect_continue = true;
            }
        }
        7 if name_slice == UPGRADE => {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        10 if name_slice == CONNECTION || name_slice == KEEP_ALIVE => {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        14 if name_slice == CONTENT_LENGTH => {
            validate_qpack_content_length(val_slice, max_body_size, declared_content_length)?;
        }
        16 if name_slice == PROXY_CONNECTION => {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        17 if name_slice == TRANSFER_ENCODING => {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        _ => {}
    }
    Ok(())
}

/// Outlined validation for QPACK `CONNECT` or custom non-HTTP/HTTPS request schemes.
///
/// # Arguments
///
/// - `&Method` - Parsed HTTP method.
/// - `Option<&str>` - Resolved scheme string, if present.
/// - `bool` - Whether `:path` was provided.
/// - `bool` - Whether `:authority` was provided.
/// - `&mut String` - Request target string (normalized to `/` for `CONNECT`).
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when valid, or `400 Bad Request`.
#[cold]
#[inline(never)]
fn validate_qpack_connect_or_custom_scheme(
    method: &Method,
    scheme_str: Option<&str>,
    has_path: bool,
    has_authority: bool,
    target: &mut String,
) -> Result<(), RequestError> {
    if *method == Method::Connect {
        if has_path || scheme_str.is_some() || !has_authority {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        target.clear();
        target.push_str(DEFAULT_HTTP_PATH);
        return Ok(());
    }
    let scheme_value: &str = scheme_str.ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let scheme_bytes: &[u8] = scheme_value.as_bytes();
    let scheme_valid: bool = scheme_bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme_bytes
            .iter()
            .all(|byte: &u8| byte.is_ascii_alphanumeric() || H3_SCHEME_PUNCTUATION.contains(byte));
    if !(has_path && scheme_valid && scheme_value.parse::<Scheme>().is_ok()) {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    Ok(())
}

/// Outlined validator for QPACK `content-length` request headers.
///
/// # Arguments
///
/// - `&str` - Raw `content-length` header value.
/// - `usize` - Maximum permitted request body length.
/// - `&mut Option<usize>` - Active declared content-length slot.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` when valid, or length/limit error.
#[inline(never)]
fn validate_qpack_content_length(
    val_slice: &str,
    max_body_size: usize,
    declared_content_length: &mut Option<usize>,
) -> Result<(), RequestError> {
    if declared_content_length.is_some() {
        return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
    }
    let parsed_len: usize = parse_ascii_length(val_slice)?;
    if max_body_size != DEFAULT_LOW_SECURITY_MAX_BODY_SIZE && parsed_len > max_body_size {
        return Err(RequestError::ContentLengthTooLarge(
            HttpStatus::PayloadTooLarge,
        ));
    }
    *declared_content_length = Some(parsed_len);
    Ok(())
}

/// Decodes a QPACK request header block with connection-local raw `:authority` wire-bytes caching,
/// bypassing Huffman decoding and authority validation on repeated keep-alive requests.
///
/// # Arguments
///
/// - `&[u8]` - The `HEADERS` frame payload bytes.
/// - `&RequestConfig` - Security limits for path, headers and body size.
/// - `H3DecodeDest<'_>` - Destination request, target buffer, and connection-local header pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable Huffman name and value scratch buffers.
/// - `&mut String` - Connection-local last validated `:authority` value.
/// - `&mut StackBuf<u8, 64>` - Connection-local raw QPACK wire bytes of the last validated `:authority`.
///
/// # Returns
///
/// - `Result<H3DecodedRequestMeta, RequestError>` - Extracted framing metadata or protocol error.
pub(crate) fn decode_qpack_request_cached_raw(
    payload: &[u8],
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    last_valid_authority: &mut String,
    last_authority_raw: &mut StackBuf<u8, 64>,
) -> Result<H3DecodedRequestMeta, RequestError> {
    let mut huffman_cache: H3HuffmanCache = new_h3_huffman_cache();
    decode_qpack_request_cached_full(
        payload,
        config,
        dest,
        huffman_scratch,
        last_valid_authority,
        last_authority_raw,
        &mut huffman_cache,
    )
}

/// Decodes a QPACK request header block with connection-local raw `:authority` wire-bytes caching
/// and direct-mapped Huffman string caching, bypassing repeated Huffman decoding and validation.
///
/// # Arguments
///
/// - `&[u8]` - The `HEADERS` frame payload bytes.
/// - `&RequestConfig` - Security limits for path, headers and body size.
/// - `H3DecodeDest<'_>` - Destination request, target buffer, and connection-local header pool.
/// - `(&mut Vec<u8>, &mut Vec<u8>)` - Reusable Huffman name and value scratch buffers.
/// - `&mut String` - Connection-local last validated `:authority` value.
/// - `&mut StackBuf<u8, 64>` - Connection-local raw QPACK wire bytes of the last validated `:authority`.
/// - `&mut H3HuffmanCache` - Per-connection direct-mapped Huffman decode cache.
///
/// # Returns
///
/// - `Result<H3DecodedRequestMeta, RequestError>` - Extracted framing metadata or protocol error.
pub(crate) fn decode_qpack_request_cached_full(
    payload: &[u8],
    config: &RequestConfig,
    dest: H3DecodeDest<'_>,
    huffman_scratch: (&mut Vec<u8>, &mut Vec<u8>),
    last_valid_authority: &mut String,
    last_authority_raw: &mut StackBuf<u8, 64>,
    huffman_cache: &mut H3HuffmanCache,
) -> Result<H3DecodedRequestMeta, RequestError> {
    let (request, target, local_pool): (
        &mut Request,
        &mut String,
        &mut Vec<(String, VecDeque<String>)>,
    ) = dest;
    let (name_scratch, val_scratch): (&mut Vec<u8>, &mut Vec<u8>) = huffman_scratch;
    if payload.len() < 2 || payload[0] != 0 || payload[1] != 0 {
        drain_protocol_headers_to_pool(request.get_mut_headers(), local_pool);
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    let mut pos: usize = 2;
    if !request.get_querys().is_empty() {
        drain_protocol_headers_to_pool(request.get_mut_querys(), local_pool);
    }
    if !request.get_body().is_empty() {
        request.get_mut_body().clear();
    }
    if request.get_headers().len() > MAX_PROTOCOL_REUSED_HEADERS {
        drain_protocol_headers_to_pool(request.get_mut_headers(), local_pool);
    }
    if *request.get_version() != HttpVersion::Http3 {
        request.set_version(HttpVersion::Http3);
    }
    let max_header_count: usize = config.get_max_header_count();
    let max_key_size: usize = config.get_max_header_key_size();
    let max_val_size: usize = config.get_max_header_value_size();
    let max_body_size: usize = config.get_max_body_size();
    let has_header_limits: bool = (max_header_count & max_key_size & max_val_size) != usize::MAX;
    let mut method: Option<Method> = None;
    let mut scheme: Option<&str> = None;
    let mut scheme_owned: Option<String> = None;
    let mut has_path: bool = false;
    let mut is_root_path: bool = false;
    if payload.len() >= 4 && payload[3] == QPACK_STATIC_SCHEME_HTTPS {
        if payload[2] == QPACK_STATIC_METHOD_GET {
            method = Some(Method::Get);
            scheme = Some(HTTPS_SCHEME);
            pos = 4;
            if payload.get(4) == Some(&QPACK_STATIC_PATH_ROOT) {
                has_path = true;
                is_root_path = true;
                if target.as_str() != DEFAULT_HTTP_PATH {
                    target.clear();
                    target.push_str(DEFAULT_HTTP_PATH);
                }
                pos = 5;
            }
        } else if payload[2] == QPACK_STATIC_METHOD_POST {
            method = Some(Method::Post);
            scheme = Some(HTTPS_SCHEME);
            pos = 4;
        }
    }
    let mut authority_buf: StackBuf<u8, 128> = StackBuf::new();
    let mut authority_raw_span: Option<(usize, usize)> = None;
    let mut has_authority: bool = false;
    let mut authority_matches_cached: bool = false;
    let mut authority_owned: Option<String> = None;
    let mut host_buf: StackBuf<u8, 128> = StackBuf::new();
    let mut has_host: bool = false;
    let mut host_matches_cached: bool = false;
    let mut host_owned: Option<String> = None;
    let mut declared_content_length: Option<usize> = None;
    let mut expect_continue: bool = false;
    let mut seen_regular_header: bool = false;
    let mut header_count: usize = 0;
    let mut tables_cache: Option<&'static [[u16; 256]]> = None;
    let prev_len: usize = request.get_headers().len();
    let reuse_headers: bool = prev_len > 0;
    let mut touched_mask: u32 = 0;
    let mut new_stack: StackBuf<(String, VecDeque<String>), 4> = StackBuf::new();
    let mut new_overflow: Option<Vec<(String, VecDeque<String>)>> = None;
    let mut header_seen_mask: u64 = 0;
    let cached_authority: &str = last_valid_authority.as_str();
    let mut cached_name_buf: StackBuf<u8, H3_HUFFMAN_CACHE_DEC_CAP> = StackBuf::new();
    let loop_res: Result<(), RequestError> = (|| -> Result<(), RequestError> {
        while pos < payload.len() {
            let first: u8 = payload[pos];
            if first == QPACK_STATIC_PATH_ROOT {
                if seen_regular_header || has_path {
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                pos += 1;
                has_path = true;
                is_root_path = true;
                if target.as_str() != DEFAULT_HTTP_PATH {
                    target.clear();
                    target.push_str(DEFAULT_HTTP_PATH);
                }
                continue;
            }
            let is_static_indexed: bool = (first & 0x80) != 0;
            if !is_static_indexed && (first & 0xF0) == 0x50 {
                let low_nibble: u8 = first & 0x0F;
                if low_nibble <= 1 {
                    if seen_regular_header {
                        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                    }
                    pos += 1;
                    if low_nibble == 0 {
                        if has_authority {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        has_authority = true;
                        let raw_cached: &[u8] = last_authority_raw.as_slice();
                        if !raw_cached.is_empty() && payload[pos..].starts_with(raw_cached) {
                            pos += raw_cached.len();
                            authority_matches_cached = true;
                            continue;
                        }
                        let raw_start: usize = pos;
                        let (raw_val, used_scratch, val_consumed): (&[u8], bool, usize) =
                            decode_qpack_string_7(&payload[pos..], val_scratch, &mut tables_cache)?;
                        pos += val_consumed;
                        let val_bytes: &[u8] = if used_scratch {
                            val_scratch.as_slice()
                        } else {
                            raw_val
                        };
                        if !cached_authority.is_empty() && val_bytes == cached_authority.as_bytes()
                        {
                            authority_matches_cached = true;
                            authority_raw_span = Some((raw_start, pos));
                        } else {
                            let val_str: &str = validate_h3_header_value(val_bytes)?;
                            let bytes: &[u8] = val_str.as_bytes();
                            if !authority_buf.try_extend_from_slice(bytes) {
                                authority_owned = Some(val_str.to_owned());
                            }
                            authority_raw_span = Some((raw_start, pos));
                        }
                    } else {
                        let (val_str, val_consumed): (&str, usize) = decode_qpack_value_7_cached(
                            &payload[pos..],
                            val_scratch,
                            huffman_cache,
                            &mut tables_cache,
                        )?;
                        pos += val_consumed;
                        if has_path || val_str.is_empty() {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        has_path = true;
                        is_root_path = val_str == DEFAULT_HTTP_PATH;
                        if target.as_str() != val_str {
                            target.clear();
                            target.push_str(val_str);
                        }
                    }
                    continue;
                }
            }
            let (name_slice, val_slice, skip_special_check): (&str, &str, bool) =
                if is_static_indexed {
                    if (first & 0x40) == 0 {
                        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                    }
                    let idx_low: u8 = first & 0x3F;
                    if (29..63).contains(&idx_low) {
                        pos += 1;
                        let (name, val): (&str, &str) = QPACK_STATIC_TABLE[usize::from(idx_low)];
                        (name, val, true)
                    } else {
                        let idx: usize = if idx_low < 63 {
                            pos += 1;
                            usize::from(idx_low)
                        } else if let Some(&next) = payload.get(pos + 1)
                            && next < 0x80
                        {
                            pos += 2;
                            63 + usize::from(next)
                        } else {
                            let (idx_u64, consumed): (u64, usize) =
                                decode_prefix_int(&payload[pos..], 6)?;
                            pos += consumed;
                            idx_u64.min(QPACK_STATIC_TABLE.len() as u64) as usize
                        };
                        let (name, val): (&str, &str) = *QPACK_STATIC_TABLE
                            .get(idx)
                            .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
                        let is_plain: bool = (QPACK_PLAIN_STATIC_MASK & (1u128 << idx)) != 0;
                        (name, val, is_plain)
                    }
                } else if (first & 0x40) != 0 {
                    if (first & 0x10) == 0 {
                        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                    }
                    let idx_low: u8 = first & 0x0F;
                    let idx: usize = if idx_low < 15 {
                        pos += 1;
                        usize::from(idx_low)
                    } else if let Some(&next) = payload.get(pos + 1)
                        && next < 0x80
                    {
                        pos += 2;
                        15 + usize::from(next)
                    } else {
                        let (idx_u64, name_consumed): (u64, usize) =
                            decode_prefix_int(&payload[pos..], 4)?;
                        pos += name_consumed;
                        idx_u64.min(QPACK_STATIC_TABLE.len() as u64) as usize
                    };
                    let (static_name, _): (&str, &str) = *QPACK_STATIC_TABLE
                        .get(idx)
                        .ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
                    let (val_str, val_consumed): (&str, usize) = decode_qpack_value_7_cached(
                        &payload[pos..],
                        val_scratch,
                        huffman_cache,
                        &mut tables_cache,
                    )?;
                    pos += val_consumed;
                    let is_plain: bool = (QPACK_PLAIN_STATIC_MASK & (1u128 << idx)) != 0;
                    (static_name, val_str, is_plain)
                } else if (first & 0x20) != 0 {
                    let (name_str, name_consumed): (&str, usize) = decode_qpack_name_3_cached(
                        &payload[pos..],
                        name_scratch,
                        &mut cached_name_buf,
                        huffman_cache,
                        &mut tables_cache,
                    )?;
                    pos += name_consumed;
                    let (val_str, val_consumed): (&str, usize) = decode_qpack_value_7_cached(
                        &payload[pos..],
                        val_scratch,
                        huffman_cache,
                        &mut tables_cache,
                    )?;
                    pos += val_consumed;
                    (name_str, val_str, false)
                } else {
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                };
            if !skip_special_check && name_slice.starts_with(':') {
                if seen_regular_header {
                    return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                }
                match name_slice {
                    ":method" => {
                        if method.is_some() || val_slice.is_empty() {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        method = Some(parse_qpack_method_value(val_slice, is_static_indexed)?);
                    }
                    ":scheme" => {
                        if scheme.is_some() || scheme_owned.is_some() || val_slice.is_empty() {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        if val_slice == HTTP_SCHEME {
                            scheme = Some(HTTP_SCHEME);
                        } else if val_slice == HTTPS_SCHEME {
                            scheme = Some(HTTPS_SCHEME);
                        } else {
                            scheme_owned = Some(val_slice.to_owned());
                        }
                    }
                    ":path" => {
                        if has_path || val_slice.is_empty() {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        has_path = true;
                        is_root_path = val_slice == DEFAULT_HTTP_PATH;
                        if target.as_str() != val_slice {
                            target.clear();
                            target.push_str(val_slice);
                        }
                    }
                    ":authority" => {
                        if has_authority {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        has_authority = true;
                        if !cached_authority.is_empty() && val_slice == cached_authority {
                            authority_matches_cached = true;
                        } else {
                            let bytes: &[u8] = val_slice.as_bytes();
                            if !authority_buf.try_extend_from_slice(bytes) {
                                authority_owned = Some(val_slice.to_owned());
                            }
                        }
                    }
                    _ => return Err(RequestError::HttpRead(HttpStatus::BadRequest)),
                }
                continue;
            }
            seen_regular_header = true;
            header_count += 1;
            if has_header_limits {
                if header_count > max_header_count {
                    return Err(RequestError::TooManyHeaders(
                        HttpStatus::RequestHeaderFieldsTooLarge,
                    ));
                }
                if name_slice.len() > max_key_size {
                    return Err(RequestError::HeaderKeyTooLong(
                        HttpStatus::RequestHeaderFieldsTooLarge,
                    ));
                }
                if val_slice.len() > max_val_size {
                    return Err(RequestError::HeaderValueTooLong(
                        HttpStatus::RequestHeaderFieldsTooLarge,
                    ));
                }
            }
            if !skip_special_check
                && name_slice.len() <= 17
                && ((QPACK_SPECIAL_LEN_MASK >> name_slice.len()) & 1) != 0
            {
                validate_qpack_special_regular(
                    name_slice,
                    val_slice,
                    cached_authority,
                    (has_authority, authority_matches_cached),
                    max_body_size,
                    (
                        &mut has_host,
                        &mut host_matches_cached,
                        &mut host_buf,
                        &mut host_owned,
                    ),
                    (&mut declared_content_length, &mut expect_continue),
                )?;
            }
            if reuse_headers {
                if !try_update_reused_protocol_header(
                    request.get_mut_headers(),
                    &mut touched_mask,
                    name_slice,
                    val_slice,
                ) {
                    stage_new_protocol_header(
                        &mut new_stack,
                        &mut new_overflow,
                        local_pool,
                        name_slice,
                        val_slice,
                    );
                }
            } else {
                insert_pooled_map_entry(
                    request.get_mut_headers(),
                    local_pool,
                    &mut header_seen_mask,
                    name_slice,
                    val_slice,
                );
            }
        }
        Ok(())
    })();
    if let Err(error) = loop_res {
        drain_protocol_headers_to_pool(request.get_mut_headers(), local_pool);
        return Err(error);
    }
    if reuse_headers {
        finalize_reused_protocol_headers(
            request.get_mut_headers(),
            touched_mask,
            prev_len,
            &mut new_stack,
            new_overflow,
            local_pool,
        );
    }
    let method: Method = method.ok_or(RequestError::HttpRead(HttpStatus::BadRequest))?;
    let scheme_str: Option<&str> = scheme.or(scheme_owned.as_deref());
    if method == Method::Connect || scheme.is_none() {
        validate_qpack_connect_or_custom_scheme(
            &method,
            scheme_str,
            has_path,
            has_authority,
            target,
        )?;
    } else if !has_path {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    if method != Method::Connect
        && !is_root_path
        && !target.starts_with(DEFAULT_HTTP_PATH)
        && !(target == "*" && method == Method::Options)
    {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    let split_target: Option<(&str, &str)> = if is_root_path || method == Method::Connect {
        None
    } else {
        let Some(parts) = split_validated_protocol_target(target.as_str()) else {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        };
        Some(parts)
    };
    let max_path_size: usize = config.get_max_path_size();
    if max_path_size != DEFAULT_LOW_SECURITY_MAX_PATH_SIZE && target.len() > max_path_size {
        return Err(RequestError::PathTooLong(HttpStatus::URITooLong));
    }
    let effective_cached: bool = if has_authority {
        authority_matches_cached
    } else if has_host {
        host_matches_cached
    } else {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    };
    if !effective_cached {
        let effective_candidate: &str = if has_authority {
            match authority_owned.as_deref() {
                Some(owned) => owned,
                // SAFETY: `authority_buf` was copied directly from validated UTF-8 `val_slice`.
                None => unsafe { from_utf8_unchecked(authority_buf.as_slice()) },
            }
        } else {
            match host_owned.as_deref() {
                Some(owned) => owned,
                // SAFETY: `host_buf` was copied directly from validated UTF-8 `val_slice`.
                None => unsafe { from_utf8_unchecked(host_buf.as_slice()) },
            }
        };
        if !is_valid_authority_value(effective_candidate) {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        last_valid_authority.clear();
        last_valid_authority.push_str(effective_candidate);
        last_authority_raw.clear();
        if let Some((raw_start, raw_end)) = authority_raw_span {
            let _: bool = last_authority_raw.try_extend_from_slice(&payload[raw_start..raw_end]);
        }
    } else if let Some((raw_start, raw_end)) = authority_raw_span {
        last_authority_raw.clear();
        let _: bool = last_authority_raw.try_extend_from_slice(&payload[raw_start..raw_end]);
    }
    let effective_authority: &str = last_valid_authority.as_str();
    if has_authority && has_host && !host_matches_cached {
        let host: &str = match host_owned.as_deref() {
            Some(owned) => owned,
            // SAFETY: `host_buf` was copied directly from validated UTF-8 `val_slice`.
            None => unsafe { from_utf8_unchecked(host_buf.as_slice()) },
        };
        if effective_authority != host && !same_authority(effective_authority, host, scheme_str) {
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
    }
    let host_out: &mut String = request.get_mut_host();
    if host_out.as_str() != effective_authority {
        host_out.clear();
        host_out.push_str(effective_authority);
    }
    if let Some((clean_path, query_str)) = split_target {
        let req_path: &mut String = request.get_mut_path();
        if req_path.as_str() != clean_path {
            req_path.clear();
            req_path.push_str(clean_path);
        }
        if !query_str.is_empty() {
            fill_request_querys_from_pool(query_str, request.get_mut_querys(), local_pool);
        }
    } else {
        let req_path: &mut String = request.get_mut_path();
        if req_path.as_str() != DEFAULT_HTTP_PATH {
            req_path.clear();
            req_path.push_str(DEFAULT_HTTP_PATH);
        }
    }
    let is_head: bool = method.is_head();
    request.set_method(method);
    Ok(H3DecodedRequestMeta {
        declared_content_length,
        expect_continue: expect_continue && declared_content_length != Some(0),
        is_head,
    })
}

/// Writes a single QPACK header field line using static-table shortcuts where available.
///
/// # Arguments
///
/// - `&[u8]` - Lowercase header name bytes.
/// - `&[u8]` - Header value bytes.
/// - `&mut Vec<u8>` - Destination QPACK header block buffer.
#[inline]
fn encode_qpack_header(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    match name.len() {
        4 => {
            if name == QPACK_DATE_NAME {
                out.push(0x50 | 6);
                encode_prefix_int(0x00, 7, value.len() as u64, out);
                out.extend_from_slice(value);
                return;
            }
            if name == QPACK_ETAG_NAME {
                out.push(0x50 | 7);
                encode_prefix_int(0x00, 7, value.len() as u64, out);
                out.extend_from_slice(value);
                return;
            }
            if name == QPACK_VARY_NAME {
                match value {
                    QPACK_VARY_AE => {
                        out.push(0xC0 | 59);
                        return;
                    }
                    QPACK_VARY_ORIGIN => {
                        out.push(0xC0 | 60);
                        return;
                    }
                    _ => {
                        encode_prefix_int(0x50, 4, 59, out);
                        encode_prefix_int(0x00, 7, value.len() as u64, out);
                        out.extend_from_slice(value);
                        return;
                    }
                }
            }
        }
        6 if name == QPACK_SERVER_NAME => {
            encode_prefix_int(0x50, 4, 92, out);
            encode_prefix_int(0x00, 7, value.len() as u64, out);
            out.extend_from_slice(value);
            return;
        }
        8 if name == QPACK_LOCATION_NAME => {
            out.push(0x50 | 12);
            encode_prefix_int(0x00, 7, value.len() as u64, out);
            out.extend_from_slice(value);
            return;
        }
        10 if name == QPACK_SET_COOKIE_NAME => {
            out.push(0x50 | 14);
            encode_prefix_int(0x00, 7, value.len() as u64, out);
            out.extend_from_slice(value);
            return;
        }
        12 if name == QPACK_CONTENT_TYPE_NAME => match value {
            QPACK_CONTENT_TYPE_HTML => {
                out.push(0xC0 | 52);
                return;
            }
            QPACK_CONTENT_TYPE_PLAIN => {
                out.push(0xC0 | 53);
                return;
            }
            QPACK_CONTENT_TYPE_PLAIN_UTF8 => {
                out.push(0xC0 | 54);
                return;
            }
            QPACK_CONTENT_TYPE_JSON => {
                out.push(0xC0 | 46);
                return;
            }
            QPACK_CT_CSS => {
                out.push(0xC0 | 51);
                return;
            }
            QPACK_CT_JS => {
                out.push(0xC0 | 45);
                return;
            }
            QPACK_CT_PNG => {
                out.push(0xC0 | 50);
                return;
            }
            QPACK_CT_JPEG => {
                out.push(0xC0 | 49);
                return;
            }
            _ => {
                encode_prefix_int(0x50, 4, 44, out);
                encode_prefix_int(0x00, 7, value.len() as u64, out);
                out.extend_from_slice(value);
                return;
            }
        },
        13 => {
            if name == QPACK_CACHE_CONTROL_NAME {
                match value {
                    QPACK_CC_MAX_AGE_0 => {
                        out.push(0xC0 | 36);
                        return;
                    }
                    QPACK_CC_NO_CACHE => {
                        out.push(0xC0 | 39);
                        return;
                    }
                    QPACK_CC_NO_STORE => {
                        out.push(0xC0 | 40);
                        return;
                    }
                    QPACK_CC_PUBLIC_YEAR => {
                        out.push(0xC0 | 41);
                        return;
                    }
                    _ => {
                        encode_prefix_int(0x50, 4, 36, out);
                        encode_prefix_int(0x00, 7, value.len() as u64, out);
                        out.extend_from_slice(value);
                        return;
                    }
                }
            }
            if name == QPACK_ACCEPT_RANGES_NAME {
                if value == QPACK_AR_BYTES {
                    out.push(0xC0 | 32);
                    return;
                }
                encode_prefix_int(0x50, 4, 32, out);
                encode_prefix_int(0x00, 7, value.len() as u64, out);
                out.extend_from_slice(value);
                return;
            }
        }
        14 if name == CONTENT_LENGTH.as_bytes() => {
            if value == b"0" {
                out.push(0xC0 | 4);
                return;
            }
            out.push(0x50 | 4);
            encode_prefix_int(0x00, 7, value.len() as u64, out);
            out.extend_from_slice(value);
            return;
        }
        15 if name == QPACK_X_FRAME_OPTIONS_NAME => match value {
            QPACK_XFO_DENY => {
                encode_prefix_int(0xC0, 6, 97, out);
                return;
            }
            QPACK_XFO_SAMEORIGIN => {
                encode_prefix_int(0xC0, 6, 98, out);
                return;
            }
            _ => {
                encode_prefix_int(0x50, 4, 97, out);
                encode_prefix_int(0x00, 7, value.len() as u64, out);
                out.extend_from_slice(value);
                return;
            }
        },
        16 if name == QPACK_CONTENT_ENCODING_NAME => match value {
            QPACK_CE_BR => {
                out.push(0xC0 | 42);
                return;
            }
            QPACK_CE_GZIP => {
                out.push(0xC0 | 43);
                return;
            }
            _ => {
                encode_prefix_int(0x50, 4, 42, out);
                encode_prefix_int(0x00, 7, value.len() as u64, out);
                out.extend_from_slice(value);
                return;
            }
        },
        22 if name == QPACK_X_CONTENT_TYPE_OPTIONS_NAME => {
            if value == QPACK_NOSNIFF {
                out.push(0xC0 | 61);
                return;
            }
            encode_prefix_int(0x50, 4, 61, out);
            encode_prefix_int(0x00, 7, value.len() as u64, out);
            out.extend_from_slice(value);
            return;
        }
        27 if name == QPACK_ACAO_NAME => {
            if value == QPACK_WILDCARD {
                out.push(0xC0 | 35);
                return;
            }
            encode_prefix_int(0x50, 4, 35, out);
            encode_prefix_int(0x00, 7, value.len() as u64, out);
            out.extend_from_slice(value);
            return;
        }
        _ => {}
    }
    encode_prefix_int(0x20, 3, name.len() as u64, out);
    out.extend_from_slice(name);
    encode_prefix_int(0x00, 7, value.len() as u64, out);
    out.extend_from_slice(value);
}

/// Encodes `:status` using QPACK static indices when available, or a literal field line.
///
/// # Arguments
///
/// - `usize` - Validated three-digit HTTP status code.
/// - `&mut Vec<u8>` - Destination QPACK header block buffer.
#[inline(always)]
fn encode_qpack_status(status_code: usize, out: &mut Vec<u8>) {
    let static_idx: Option<u64> = match status_code {
        200 => Some(25),
        103 => Some(24),
        304 => Some(26),
        404 => Some(27),
        503 => Some(28),
        100 => Some(63),
        204 => Some(64),
        206 => Some(65),
        302 => Some(66),
        400 => Some(67),
        403 => Some(68),
        421 => Some(69),
        425 => Some(70),
        500 => Some(71),
        _ => None,
    };
    if let Some(idx) = static_idx {
        encode_prefix_int(0xC0, 6, idx, out);
        return;
    }
    encode_prefix_int(0x50, 4, 25, out);
    let digits: [u8; 3] = [
        (status_code / 100) as u8 + ZERO_STR_U8,
        ((status_code / 10) % 10) as u8 + ZERO_STR_U8,
        (status_code % 10) as u8 + ZERO_STR_U8,
    ];
    out.push(3);
    out.extend_from_slice(&digits);
}

/// Validates an HTTP response header name token (RFC 9110 §5.6.2, case-insensitive ASCII token).
///
/// # Arguments
///
/// - `&[u8]` - Header name bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a legal HTTP token character.
#[inline(always)]
pub(crate) fn is_valid_response_header_name(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|byte: &u8| H3_TOKEN_TABLE[*byte as usize])
}

/// Validates an HTTP response header value (matching `http::HeaderValue::from_bytes`).
///
/// # Arguments
///
/// - `&[u8]` - Header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is visible ASCII, space, HTAB, or obs-text (`>= 0x80`).
#[inline(always)]
pub(crate) fn is_valid_response_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&byte: &u8| byte >= 0x20 && byte != 0x7f || byte == b'\t')
}

/// Checks whether a response header name is a static hop-by-hop field forbidden in HTTP/3.
///
/// # Arguments
///
/// - `&str` - The header name.
///
/// # Returns
///
/// - `bool` - `true` when the header must be stripped.
#[inline(always)]
pub(crate) fn is_hop_by_hop_h3_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(CONNECTION)
        || name.eq_ignore_ascii_case(KEEP_ALIVE)
        || name.eq_ignore_ascii_case(PROXY_CONNECTION)
        || name.eq_ignore_ascii_case(UPGRADE)
        || name.eq_ignore_ascii_case(TE)
        || name.eq_ignore_ascii_case(TRAILER_HEADER)
}

/// Fast-path QPACK encoder matching canonical `Response::build()` 200 OK heads directly on a
/// full wire buffer without scanning for the header terminator first.
///
/// # Arguments
///
/// - `&[u8]` - Candidate serialized response bytes (head + optional body).
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut Vec<u8>` - Destination wire buffer receiving the complete HTTP/3 `HEADERS` frame.
///
/// # Returns
///
/// - `Option<(H3EncodedResponseMeta, usize)>` - Framing metadata and body start offset when matched.
#[inline(always)]
pub(crate) fn try_encode_fast_h3_200_wire(
    bytes: &[u8],
    is_head: bool,
    out: &mut Vec<u8>,
) -> Option<(H3EncodedResponseMeta, usize)> {
    let (prefix_len, rest): (usize, &[u8]) =
        if let Some(after) = bytes.strip_prefix(FAST_PROTOCOL_H3_200_PREFIX) {
            (FAST_PROTOCOL_H3_200_PREFIX.len(), after)
        } else {
            let after: &[u8] = bytes.strip_prefix(FAST_PROTOCOL_H11_200_PREFIX)?;
            (FAST_PROTOCOL_H11_200_PREFIX.len(), after)
        };
    let max_digits: usize = rest.len().min(20);
    let mut digits_len: usize = 0;
    let mut length: usize = 0;
    while digits_len < max_digits {
        let byte: u8 = rest[digits_len];
        if !byte.is_ascii_digit() {
            break;
        }
        length = length
            .checked_mul(10)?
            .checked_add((byte - ZERO_STR_U8) as usize)?;
        digits_len += 1;
    }
    if digits_len == 0 || !rest[digits_len..].starts_with(FAST_PROTOCOL_DEFAULT_SUFFIX) {
        return None;
    }
    let digits: &[u8] = &rest[..digits_len];
    let body_start: usize = prefix_len + digits_len + FAST_PROTOCOL_DEFAULT_SUFFIX.len();
    let is_zero: bool = digits == b"0";
    let block_len: usize = if is_zero { 5 } else { 6 + digits_len };
    let total: usize = 2 + block_len;
    let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total);
    // SAFETY: `writer` reserved exact `total == 2 + block_len` bytes matching all writes below.
    unsafe {
        writer.write_bytes_unchecked(&[
            H3_FRAME_HEADERS as u8,
            block_len as u8,
            0x00,
            0x00,
            0xC0 | 25,
        ]);
        if is_zero {
            writer.write_bytes_unchecked(&[0xC4, 0xF4]);
        } else {
            writer.write_bytes_unchecked(&[0x50 | 4, digits_len as u8]);
            writer.write_bytes_unchecked(digits);
            writer.write_byte_unchecked(0xC0 | 52);
        }
    }
    let _: usize = writer.finish();
    Some((
        H3EncodedResponseMeta {
            announced_len: if is_head { None } else { Some(length) },
            suppress_body: is_head,
        },
        body_start,
    ))
}

/// Fast-path QPACK encoder for canonical `Response::build()` 200 OK heads without UTF-8 or scratch buffers.
///
/// # Arguments
///
/// - `&[u8]` - Serialized HTTP response head bytes.
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut Vec<u8>` - Destination wire buffer receiving the complete HTTP/3 `HEADERS` frame.
///
/// # Returns
///
/// - `Option<H3EncodedResponseMeta>` - Framing metadata when `head` matched the fast layout.
#[inline(always)]
fn try_encode_fast_h3_200_head(
    head: &[u8],
    is_head: bool,
    out: &mut Vec<u8>,
) -> Option<H3EncodedResponseMeta> {
    let rest: &[u8] = head
        .strip_prefix(FAST_PROTOCOL_H3_200_PREFIX)
        .or_else(|| head.strip_prefix(FAST_PROTOCOL_H11_200_PREFIX))?;
    let digits: &[u8] = rest.strip_suffix(FAST_PROTOCOL_DEFAULT_SUFFIX)?;
    if digits.is_empty() || digits.len() > 20 {
        return None;
    }
    let mut length: usize = 0;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        length = length
            .checked_mul(10)?
            .checked_add((byte - ZERO_STR_U8) as usize)?;
    }
    let block_len: usize = if digits == b"0" { 5 } else { 6 + digits.len() };
    out.reserve(2 + block_len);
    out.push(H3_FRAME_HEADERS as u8);
    out.push(block_len as u8);
    out.push(0x00);
    out.push(0x00);
    out.push(0xC0 | 25);
    if digits == b"0" {
        out.push(0xC0 | 4);
    } else {
        out.push(0x50 | 4);
        out.push(digits.len() as u8);
        out.extend_from_slice(digits);
    }
    out.push(0xC0 | 52);
    Some(H3EncodedResponseMeta {
        announced_len: if is_head { None } else { Some(length) },
        suppress_body: is_head,
    })
}

/// Patches the HTTP/3 frame length varint at `frame_start + 1` in place using a stack buffer.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Wire buffer holding the frame type, 1-byte placeholder, and encoded payload.
/// - `usize` - Offset of the frame type byte inside `out`.
/// - `usize` - Offset of the first payload byte inside `out`.
#[inline(always)]
fn patch_h3_frame_len(out: &mut Vec<u8>, frame_start: usize, payload_start: usize) {
    let block_len: usize = out.len() - payload_start;
    if block_len < 64 {
        out[frame_start + 1] = block_len as u8;
        return;
    }
    let mut len_buf: [MaybeUninit<u8>; 8] = [const { MaybeUninit::uninit() }; 8];
    let varint_len: usize = encode_varint_stack(block_len as u64, &mut len_buf);
    // SAFETY: `encode_varint_stack` initialized `0..varint_len` bytes.
    let len_slice: &[u8] = unsafe { RawCast::uninit_slice_assume_init(&len_buf, varint_len) };
    let extra: usize = varint_len - 1;
    let old_len: usize = out.len();
    out.resize(old_len + extra, 0);
    out.copy_within(payload_start..old_len, payload_start + extra);
    out[frame_start + 1..frame_start + 1 + varint_len].copy_from_slice(len_slice);
}

/// Encodes an HTTP/3 `HEADERS` frame directly from a framework [`Response`] without HTTP/1.1 serialization.
///
/// Returns `None` when active compression, `Transfer-Encoding`, or `Connection`-nominated headers
/// require falling back to the standard wire path.
///
/// # Arguments
///
/// - `&Response` - The framework response to encode.
/// - `bool` - Whether the caller invoked a head-only send (`try_send_response_head`).
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut Vec<u8>` - Destination wire buffer receiving the complete HTTP/3 `HEADERS` frame.
///
/// # Returns
///
/// - `Option<Result<H3EncodedResponseMeta, ResponseError>>` - Encoded framing metadata, or `None` to fall back.
#[inline(always)]
pub(crate) fn encode_h3_response_direct(
    response: &Response,
    is_head_call: bool,
    req_is_head: bool,
    out: &mut Vec<u8>,
) -> Option<Result<H3EncodedResponseMeta, ResponseError>> {
    let status_code: usize = response.get_status_code();
    if let Err(error) = validate_status_code(status_code) {
        return Some(Err(error));
    }
    let effective_is_head: bool = is_head_call || req_is_head;
    let is_bodyless: bool = (100..=199).contains(&status_code)
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code();
    let suppress_body: bool = is_bodyless_status(status_code, effective_is_head);
    let body_len: usize = response.get_body().len();
    let resp_headers: &ResponseHeaders = response.get_headers();
    if resp_headers.is_empty() && status_code == HttpStatus::Ok.code() && !is_head_call {
        let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
        let digits: &[u8] = format_usize_digits(body_len, &mut digits_buf);
        let block_len: usize = if body_len == 0 { 5 } else { 6 + digits.len() };
        let total: usize = 2 + block_len;
        let mut writer: VecSpareWriter<'_> = VecSpareWriter::with_reserved(out, total);
        // SAFETY: `writer` reserved exact `total == 2 + block_len` bytes matching all writes below.
        unsafe {
            writer.write_bytes_unchecked(&[
                H3_FRAME_HEADERS as u8,
                block_len as u8,
                0x00,
                0x00,
                0xC0 | 25,
            ]);
            if body_len == 0 {
                writer.write_bytes_unchecked(&[0xC4, 0xF4]);
            } else {
                writer.write_bytes_unchecked(&[0x50 | 4, digits.len() as u8]);
                writer.write_bytes_unchecked(digits);
                writer.write_byte_unchecked(0xC0 | 52);
            }
        }
        let _: usize = writer.finish();
        return Some(Ok(H3EncodedResponseMeta {
            announced_len: if suppress_body { None } else { Some(body_len) },
            suppress_body,
        }));
    }
    for (name, values) in resp_headers {
        if values.is_empty() {
            continue;
        }
        match name.len() {
            10 if name.eq_ignore_ascii_case(CONNECTION) => {
                for raw in values {
                    for token in raw.split(COMMA_U8 as char) {
                        let token: &str = token.trim();
                        if !token.is_empty()
                            && !token.eq_ignore_ascii_case(KEEP_ALIVE)
                            && !token.eq_ignore_ascii_case(CLOSE)
                        {
                            return None;
                        }
                    }
                }
            }
            16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                if values.back().is_some_and(|val: &String| {
                    !val.parse::<Compress>().unwrap_or_default().is_unknown()
                }) {
                    return None;
                }
            }
            17 if name.eq_ignore_ascii_case(TRANSFER_ENCODING) => {
                return None;
            }
            _ => {}
        }
    }
    let frame_start: usize = out.len();
    out.push(H3_FRAME_HEADERS as u8);
    out.push(0);
    let payload_start: usize = out.len();
    out.extend_from_slice(&[0, 0]);
    encode_qpack_status(status_code, out);
    let mut has_content_type: bool = false;
    let mut is_event_stream: bool = false;
    let mut lower_buf: [MaybeUninit<u8>; 64] = [MaybeUninit::uninit(); 64];
    for (name, values) in resp_headers {
        if values.is_empty() {
            continue;
        }
        let name_bytes: &[u8] = name.as_bytes();
        if name.starts_with(PSEUDO_HEADER_PREFIX)
            || is_hop_by_hop_h3_header(name)
            || !is_valid_response_header_name(name_bytes)
        {
            continue;
        }
        if name.len() == 14 && name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            continue;
        }
        if name.len() == 12 && name.eq_ignore_ascii_case(CONTENT_TYPE) {
            has_content_type = true;
            is_event_stream = values.back().is_some_and(|last_val: &String| {
                last_val
                    .split(SEMICOLON_U8 as char)
                    .next()
                    .unwrap_or(EMPTY_STR)
                    .trim()
                    .eq_ignore_ascii_case(TEXT_EVENT_STREAM)
            });
        }
        let has_upper: bool = name_bytes.iter().any(|b: &u8| b.is_ascii_uppercase());
        if !has_upper {
            for raw_val in values {
                let val_bytes: &[u8] = raw_val.trim().as_bytes();
                if is_valid_response_header_value(val_bytes) {
                    encode_qpack_header(name_bytes, val_bytes, out);
                }
            }
        } else if name_bytes.len() <= lower_buf.len() {
            for (idx, &b) in name_bytes.iter().enumerate() {
                lower_buf[idx].write(b.to_ascii_lowercase());
            }
            // SAFETY: Every element in `0..name_bytes.len()` was initialized in the loop above.
            let lower_name: &[u8] =
                unsafe { RawCast::uninit_slice_assume_init(&lower_buf, name_bytes.len()) };
            for raw_val in values {
                let val_bytes: &[u8] = raw_val.trim().as_bytes();
                if is_valid_response_header_value(val_bytes) {
                    encode_qpack_header(lower_name, val_bytes, out);
                }
            }
        } else {
            let lowered: String = name.to_ascii_lowercase();
            for raw_val in values {
                let val_bytes: &[u8] = raw_val.trim().as_bytes();
                if is_valid_response_header_value(val_bytes) {
                    encode_qpack_header(lowered.as_bytes(), val_bytes, out);
                }
            }
        }
    }
    if !is_bodyless && !has_content_type {
        out.push(0xC0 | 52);
    }
    let emit_cl: Option<usize> = if is_bodyless {
        if status_code == HttpStatus::ResetContent.code() {
            Some(0)
        } else {
            None
        }
    } else if is_event_stream {
        None
    } else if !is_head_call || body_len != 0 {
        Some(body_len)
    } else {
        None
    };
    if let Some(len) = emit_cl {
        if len == 0 {
            out.push(0xC0 | 4);
        } else {
            let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
            let digits: &[u8] = format_usize_digits(len, &mut digits_buf);
            out.push(0x50 | 4);
            out.push(digits.len() as u8);
            out.extend_from_slice(digits);
        }
    }
    patch_h3_frame_len(out, frame_start, payload_start);
    Some(Ok(H3EncodedResponseMeta {
        announced_len: if suppress_body { None } else { emit_cl },
        suppress_body,
    }))
}

/// Parses an HTTP/1.1 response head and writes an HTTP/3 `HEADERS` frame directly into `out`.
///
/// Validates status code, header names/values, rejects `transfer-encoding`, strips hop-by-hop
/// headers and `Connection`-nominated headers, and suppresses entity length / body on `HEAD`,
/// `1xx`, `204`, and `304` responses without allocating an intermediate `http::HeaderMap`.
///
/// # Arguments
///
/// - `&[u8]` - The serialized HTTP/1.1 response head up to and including `\r\n\r\n`.
/// - `bool` - Whether the request method was `HEAD`.
/// - `&mut Vec<u8>` - Destination buffer where the HTTP/3 `HEADERS` frame is appended.
///
/// # Returns
///
/// - `Result<H3EncodedResponseMeta, ResponseError>` - Framing metadata or validation error.
pub(crate) fn encode_h3_response_head(
    head: &[u8],
    is_head: bool,
    out: &mut Vec<u8>,
) -> Result<H3EncodedResponseMeta, ResponseError> {
    if let Some(fast) = try_encode_fast_h3_200_head(head, is_head, out) {
        return Ok(fast);
    }
    let text: &str =
        from_utf8(head).map_err(|error: Utf8Error| ResponseError::Send(error.to_string()))?;
    let mut lines: Split<'_, &'static str> = text.split(CRLF);
    let status_line: &str = lines.next().unwrap_or(EMPTY_STR);
    let mut parts: SplitWhitespace<'_> = status_line.split_whitespace();
    let version: &str = parts
        .next()
        .ok_or_else(|| ResponseError::Send(MISSING_RESPONSE_VERSION.to_owned()))?;
    if !version.starts_with(HTTP_VERSION_PREFIX) {
        return Err(ResponseError::Send(MISSING_RESPONSE_VERSION.to_owned()));
    }
    let status_token: &str = parts
        .next()
        .ok_or_else(|| ResponseError::Send(MISSING_RESPONSE_STATUS.to_owned()))?;
    let status_code: usize = status_token
        .parse::<usize>()
        .map_err(|error: ParseIntError| ResponseError::Send(error.to_string()))?;
    validate_status_code(status_code)?;
    let hide_length: bool = hides_entity_length(status_code);
    let suppress_body: bool = is_bodyless_status(status_code, is_head);
    let mut parsed_lines: StackBuf<(&str, &str), 32> = StackBuf::new();
    let mut overflow_lines: Vec<(&str, &str)> = Vec::new();
    let mut nominated: StackBuf<&str, 8> = StackBuf::new();
    let mut overflow_nominated: Vec<&str> = Vec::new();
    let mut announced_len: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(COLON) else {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        };
        let trimmed_name: &str = name.trim();
        let trimmed_value: &str = value.trim();
        if !is_valid_response_header_name(trimmed_name.as_bytes())
            || !is_valid_response_header_value(trimmed_value.as_bytes())
        {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        }
        if trimmed_name.eq_ignore_ascii_case(TRANSFER_ENCODING) {
            return Err(ResponseError::Send(
                UNSUPPORTED_TRANSFER_ENCODING.to_owned(),
            ));
        }
        if trimmed_name.eq_ignore_ascii_case(CONNECTION) {
            for token in trimmed_value.split(COMMA_STR) {
                let token: &str = token.trim();
                if !token.is_empty()
                    && !token.eq_ignore_ascii_case(KEEP_ALIVE)
                    && !token.eq_ignore_ascii_case(CLOSE)
                    && let Err(extra) = nominated.try_push(token)
                {
                    overflow_nominated.push(extra);
                }
            }
            continue;
        }
        if trimmed_name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            let value_len: usize = parse_ascii_length(trimmed_value)
                .map_err(|error: RequestError| ResponseError::Send(error.to_string()))?;
            match announced_len {
                None => announced_len = Some(value_len),
                Some(existing) if existing == value_len => {}
                Some(_) => {
                    return Err(ResponseError::Send(OVERFLOWING_RESPONSE_BODY.to_owned()));
                }
            }
            if hide_length {
                continue;
            }
        }
        if let Err(pair) = parsed_lines.try_push((trimmed_name, trimmed_value)) {
            overflow_lines.push(pair);
        }
    }
    let frame_start: usize = out.len();
    out.push(H3_FRAME_HEADERS as u8);
    out.push(0);
    let payload_start: usize = out.len();
    out.extend_from_slice(&[0, 0]);
    encode_qpack_status(status_code, out);
    let mut lower_buf: [MaybeUninit<u8>; 64] = [MaybeUninit::uninit(); 64];
    let nom_slice: &[&str] = nominated.as_slice();
    for &(name, value) in parsed_lines.as_slice().iter().chain(overflow_lines.iter()) {
        if is_hop_by_hop_h3_header(name)
            || nom_slice
                .iter()
                .chain(overflow_nominated.iter())
                .any(|token: &&str| token.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let name_bytes: &[u8] = name.as_bytes();
        let has_upper: bool = name_bytes.iter().any(|b: &u8| b.is_ascii_uppercase());
        if !has_upper {
            encode_qpack_header(name_bytes, value.as_bytes(), out);
        } else if name_bytes.len() <= lower_buf.len() {
            for (idx, &b) in name_bytes.iter().enumerate() {
                lower_buf[idx].write(b.to_ascii_lowercase());
            }
            // SAFETY: Every element in `0..name_bytes.len()` was initialized in the loop above.
            let lower_name: &[u8] =
                unsafe { RawCast::uninit_slice_assume_init(&lower_buf, name_bytes.len()) };
            encode_qpack_header(lower_name, value.as_bytes(), out);
        } else {
            let lowered: String = name.to_ascii_lowercase();
            encode_qpack_header(lowered.as_bytes(), value.as_bytes(), out);
        }
    }
    patch_h3_frame_len(out, frame_start, payload_start);
    Ok(H3EncodedResponseMeta {
        announced_len: if suppress_body { None } else { announced_len },
        suppress_body,
    })
}
