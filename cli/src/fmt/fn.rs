use super::*;

/// Fast single-load 2-byte prefix filter rejecting non-Hyperlane Rust attributes (`#[derive`, `#[inline`, `#[cfg`, `#[test`, `#[must_use`, `#[repr`, etc.) before line scanning.
///
/// # Arguments
///
/// - `&[u8]` - Full source bytes.
/// - `usize` - Offset immediately after `#[`.
///
/// # Returns
///
/// - `bool` - `true` only when the 2-byte prefix can start a Hyperlane attribute, whitespace, or `::` path.
#[inline(always)]
fn may_start_hyperlane_attr(bytes: &[u8], start: usize) -> bool {
    if start + 1 >= bytes.len() {
        return false;
    }
    let b0: usize = usize::from(bytes[start] & 63);
    let b1_bit: u32 = 1u32 << (bytes[start + 1] & 31);
    (HYPERLANE_ATTR_PAIR_MASK[b0] & b1_bit) != 0
}

/// Scans the scalar tail of `bytes` starting at `start_idx` for `#` or `\r` while tracking non-ASCII bytes.
///
/// # Arguments
///
/// - `&[u8]` - Raw source file bytes.
/// - `usize` - Starting byte offset.
/// - `bool` - Whether any non-ASCII byte was already observed before `start_idx`.
///
/// # Returns
///
/// - `(Option<usize>, bool)` - `(first_hash_or_cr_offset, saw_non_ascii_before_hit)`.
#[inline(always)]
fn scan_hash_cr_and_ascii_tail(
    bytes: &[u8],
    start_idx: usize,
    mut non_ascii: bool,
) -> (Option<usize>, bool) {
    let len: usize = bytes.len();
    let mut idx: usize = start_idx;
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == FMT_BYTE_HASH || byte == FMT_BYTE_CR {
            return (Some(idx), non_ascii);
        }
        if byte >= FMT_ASCII_HIGH_BIT {
            non_ascii = true;
        }
        idx += 1;
    }
    (None, non_ascii)
}

/// Scans `bytes` in a single NEON SIMD pass for the first `#` or `\r` byte while tracking whether any non-ASCII byte was observed.
///
/// # Arguments
///
/// - `&[u8]` - Raw source file bytes.
///
/// # Returns
///
/// - `(Option<usize>, bool)` - `(first_hash_or_cr_offset, saw_non_ascii_before_hit)`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(crate) fn scan_hash_cr_and_ascii(bytes: &[u8]) -> (Option<usize>, bool) {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    let mut non_ascii: bool = false;
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
    unsafe {
        let vhash: uint8x16_t = vdupq_n_u8(FMT_BYTE_HASH);
        let vcr: uint8x16_t = vdupq_n_u8(FMT_BYTE_CR);
        let mut acc_or: uint8x16_t = vdupq_n_u8(0);
        while idx + 32 <= len {
            let c0: uint8x16_t = vld1q_u8(ptr.add(idx));
            let c1: uint8x16_t = vld1q_u8(ptr.add(idx + 16));
            let h0: uint8x16_t = vorrq_u8(vceqq_u8(c0, vhash), vceqq_u8(c0, vcr));
            let h1: uint8x16_t = vorrq_u8(vceqq_u8(c1, vhash), vceqq_u8(c1, vcr));
            if vmaxvq_u8(vorrq_u8(h0, h1)) != 0 {
                break;
            }
            acc_or = vorrq_u8(acc_or, vorrq_u8(c0, c1));
            idx += 32;
        }
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vhash), vceqq_u8(chunk, vcr));
            if vmaxvq_u8(hit) != 0 {
                if vmaxvq_u8(acc_or) >= FMT_ASCII_HIGH_BIT {
                    non_ascii = true;
                }
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                    0,
                );
                let rel: usize = (nibbles.trailing_zeros() as usize) >> 2;
                let hit_pos: usize = idx + rel;
                if !non_ascii {
                    let mut tail_i: usize = idx;
                    while tail_i < hit_pos {
                        if bytes[tail_i] >= FMT_ASCII_HIGH_BIT {
                            non_ascii = true;
                            break;
                        }
                        tail_i += 1;
                    }
                }
                return (Some(hit_pos), non_ascii);
            }
            acc_or = vorrq_u8(acc_or, chunk);
            idx += 16;
        }
        if vmaxvq_u8(acc_or) >= FMT_ASCII_HIGH_BIT {
            non_ascii = true;
        }
    }
    scan_hash_cr_and_ascii_tail(bytes, idx, non_ascii)
}

/// Scans `bytes` in a single SSE2 SIMD pass for the first `#` or `\r` byte while tracking whether any non-ASCII byte was observed.
///
/// # Arguments
///
/// - `&[u8]` - Raw source file bytes.
///
/// # Returns
///
/// - `(Option<usize>, bool)` - `(first_hash_or_cr_offset, saw_non_ascii_before_hit)`.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn scan_hash_cr_and_ascii(bytes: &[u8]) -> (Option<usize>, bool) {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    let mut non_ascii: bool = false;
    let ptr: *const u8 = bytes.as_ptr();
    // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
    unsafe {
        let vhash: __m128i = _mm_set1_epi8(FMT_BYTE_HASH as i8);
        let vcr: __m128i = _mm_set1_epi8(FMT_BYTE_CR as i8);
        let mut acc_or: __m128i = _mm_set1_epi8(0);
        while idx + 32 <= len {
            let c0: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let c1: __m128i = _mm_loadu_si128(ptr.add(idx + 16).cast::<__m128i>());
            let h0: __m128i = _mm_or_si128(_mm_cmpeq_epi8(c0, vhash), _mm_cmpeq_epi8(c0, vcr));
            let h1: __m128i = _mm_or_si128(_mm_cmpeq_epi8(c1, vhash), _mm_cmpeq_epi8(c1, vcr));
            if _mm_movemask_epi8(_mm_or_si128(h0, h1)) != 0 {
                break;
            }
            acc_or = _mm_or_si128(acc_or, _mm_or_si128(c0, c1));
            idx += 32;
        }
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let hit: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vhash), _mm_cmpeq_epi8(chunk, vcr));
            let mask: i32 = _mm_movemask_epi8(hit);
            if mask != 0 {
                if _mm_movemask_epi8(acc_or) != 0 {
                    non_ascii = true;
                }
                let rel: usize = mask.trailing_zeros() as usize;
                let hit_pos: usize = idx + rel;
                if !non_ascii {
                    let mut tail_i: usize = idx;
                    while tail_i < hit_pos {
                        if bytes[tail_i] >= FMT_ASCII_HIGH_BIT {
                            non_ascii = true;
                            break;
                        }
                        tail_i += 1;
                    }
                }
                return (Some(hit_pos), non_ascii);
            }
            acc_or = _mm_or_si128(acc_or, chunk);
            idx += 16;
        }
        if _mm_movemask_epi8(acc_or) != 0 {
            non_ascii = true;
        }
    }
    scan_hash_cr_and_ascii_tail(bytes, idx, non_ascii)
}

/// Scans `bytes` in a scalar fallback pass for the first `#` or `\r` byte while tracking whether any non-ASCII byte was observed.
///
/// # Arguments
///
/// - `&[u8]` - Raw source file bytes.
///
/// # Returns
///
/// - `(Option<usize>, bool)` - `(first_hash_or_cr_offset, saw_non_ascii_before_hit)`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
#[inline(always)]
pub(crate) fn scan_hash_cr_and_ascii(bytes: &[u8]) -> (Option<usize>, bool) {
    scan_hash_cr_and_ascii_tail(bytes, 0, false)
}

/// Finds the next `#` or `\r` byte offset inside `bytes` using 16-byte SIMD (NEON/SSE2) with a scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - UTF-8 source bytes to scan.
///
/// # Returns
///
/// - `Option<usize>` - Relative offset of the first `#` or `\r` byte, or `None`.
#[inline(always)]
fn find_hash_or_cr(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vhash: uint8x16_t = vdupq_n_u8(b'#');
            let vcr: uint8x16_t = vdupq_n_u8(b'\r');
            while idx + 32 <= len {
                let c0: uint8x16_t = vld1q_u8(ptr.add(idx));
                let c1: uint8x16_t = vld1q_u8(ptr.add(idx + 16));
                let h0: uint8x16_t = vorrq_u8(vceqq_u8(c0, vhash), vceqq_u8(c0, vcr));
                let h1: uint8x16_t = vorrq_u8(vceqq_u8(c1, vhash), vceqq_u8(c1, vcr));
                if vmaxvq_u8(vorrq_u8(h0, h1)) != 0 {
                    break;
                }
                idx += 32;
            }
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vhash), vceqq_u8(chunk, vcr));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vhash: __m128i = _mm_set1_epi8(b'#' as i8);
            let vcr: __m128i = _mm_set1_epi8(b'\r' as i8);
            while idx + 32 <= len {
                let c0: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let c1: __m128i = _mm_loadu_si128(ptr.add(idx + 16).cast::<__m128i>());
                let h0: __m128i = _mm_or_si128(_mm_cmpeq_epi8(c0, vhash), _mm_cmpeq_epi8(c0, vcr));
                let h1: __m128i = _mm_or_si128(_mm_cmpeq_epi8(c1, vhash), _mm_cmpeq_epi8(c1, vcr));
                if _mm_movemask_epi8(_mm_or_si128(h0, h1)) != 0 {
                    break;
                }
                idx += 32;
            }
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vhash), _mm_cmpeq_epi8(chunk, vcr));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == FMT_BYTE_HASH || byte == FMT_BYTE_CR {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Finds the start offset of the line containing byte position `pos` and verifies only whitespace precedes `pos` on that line.
///
/// # Arguments
///
/// - `&[u8]` - Full source bytes.
/// - `usize` - Offset of a candidate `#` byte.
///
/// # Returns
///
/// - `Option<usize>` - Line start byte offset when only leading whitespace precedes `pos`, or `None`.
#[inline(always)]
fn leading_attr_line_start(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut cursor: usize = pos;
    while cursor > 0 {
        let prev: u8 = bytes[cursor - 1];
        if prev == b'\n' {
            return Some(cursor);
        }
        if prev != b' ' && prev != b'\t' {
            return None;
        }
        cursor -= 1;
    }
    Some(0)
}

/// Finds the next `\n` byte offset starting at `start` using 16-byte SIMD (NEON/SSE2) (or `bytes.len()` when absent).
///
/// # Arguments
///
/// - `&[u8]` - Full source bytes.
/// - `usize` - Starting scan offset.
///
/// # Returns
///
/// - `usize` - Offset of the `\n` byte or `bytes.len()`.
#[inline(always)]
fn find_line_end(bytes: &[u8], start: usize) -> usize {
    let mut idx: usize = start;
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vlf: uint8x16_t = vdupq_n_u8(b'\n');
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vlf);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return idx + ((nibbles.trailing_zeros() as usize) >> 2);
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vlf: __m128i = _mm_set1_epi8(b'\n' as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vlf));
                if mask != 0 {
                    return idx + (mask.trailing_zeros() as usize);
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        if bytes[idx] == b'\n' {
            return idx;
        }
        idx += 1;
    }
    len
}

/// Single-pass Hyperlane attribute formatter starting from byte offset `start_pos`.
///
/// # Arguments
///
/// - `&str` - Raw Rust source code.
/// - `usize` - First candidate `#` or `\r` byte offset already discovered by a prior scan.
/// - `&mut String` - Reusable scratch buffer for normalizing candidate attribute lines.
///
/// # Returns
///
/// - `Option<(String, usize)>` - `Some((formatted_source, normalized_attribute_count))` if modified, or `None` if already formatted.
pub(crate) fn try_format_hyperlane_attributes_from(
    source: &str,
    start_pos: usize,
    scratch: &mut String,
) -> Option<(String, usize)> {
    let bytes: &[u8] = source.as_bytes();
    let len: usize = bytes.len();
    let mut hits: usize = 0;
    let mut out: Option<String> = None;
    let mut copied_up_to: usize = 0;
    let mut pos: usize = start_pos;
    while pos < len {
        let Some(rel) = find_hash_or_cr(&bytes[pos..]) else {
            break;
        };
        let hit_pos: usize = pos + rel;
        let byte: u8 = bytes[hit_pos];
        if byte == b'\r' {
            if hit_pos + 1 < len && bytes[hit_pos + 1] == b'\n' {
                let dst: &mut String =
                    out.get_or_insert_with(|| String::with_capacity(source.len()));
                dst.push_str(&source[copied_up_to..hit_pos]);
                dst.push('\n');
                copied_up_to = hit_pos + 2;
                pos = hit_pos + 2;
            } else {
                pos = hit_pos + 1;
            }
            continue;
        }
        if hit_pos + 1 >= len || bytes[hit_pos + 1] != FMT_BYTE_LBRACKET {
            pos = hit_pos + 1;
            continue;
        }
        if !may_start_hyperlane_attr(bytes, hit_pos + 2) {
            pos = hit_pos + 2;
            continue;
        }
        let Some(line_start) = leading_attr_line_start(bytes, hit_pos) else {
            pos = hit_pos + 2;
            continue;
        };
        let nl_pos: usize = find_line_end(bytes, hit_pos + 2);
        let has_nl: bool = nl_pos < len;
        let had_crlf: bool = has_nl && bytes[nl_pos - 1] == b'\r';
        let content_end: usize = if had_crlf { nl_pos - 1 } else { nl_pos };
        let next_pos: usize = if has_nl { nl_pos + 1 } else { len };
        let line: &str = &source[line_start..content_end];
        if format_hyperlane_attr_line_into(line, scratch) {
            hits += 1;
            let dst: &mut String = out.get_or_insert_with(|| String::with_capacity(source.len()));
            dst.push_str(&source[copied_up_to..line_start]);
            dst.push_str(scratch.as_str());
            if has_nl {
                dst.push('\n');
            }
            copied_up_to = next_pos;
        } else if had_crlf {
            let dst: &mut String = out.get_or_insert_with(|| String::with_capacity(source.len()));
            dst.push_str(&source[copied_up_to..content_end]);
            dst.push('\n');
            copied_up_to = next_pos;
        }
        pos = next_pos;
    }
    if let Some(mut dst) = out {
        if copied_up_to < len {
            dst.push_str(&source[copied_up_to..]);
        }
        return Some((dst, hits));
    }
    None
}

/// Normalizes single-line Hyperlane attributes in `source` while reusing `scratch` across lines.
///
/// # Arguments
///
/// - `&str` - Raw Rust source code.
/// - `&mut String` - Reusable scratch buffer for normalizing candidate attribute lines.
///
/// # Returns
///
/// - `(String, usize)` - Tuple of `(formatted_source, normalized_attribute_count)`.
pub(crate) fn format_hyperlane_attributes_with_scratch(
    source: &str,
    scratch: &mut String,
) -> (String, usize) {
    try_format_hyperlane_attributes_from(source, 0, scratch)
        .unwrap_or_else(|| (source.to_owned(), 0))
}

/// Checks whether `source` starting at `start_pos` requires any Hyperlane attribute or CRLF normalization without allocating output.
///
/// # Arguments
///
/// - `&str` - Raw Rust source code.
/// - `usize` - First candidate `#` or `\r` byte offset already discovered by a prior scan.
/// - `&mut String` - Reusable scratch buffer for normalizing candidate attribute lines.
///
/// # Returns
///
/// - `bool` - `true` if formatting `source` would change its contents.
pub(crate) fn source_needs_hyperlane_attr_format_from(
    source: &str,
    start_pos: usize,
    scratch: &mut String,
) -> bool {
    let bytes: &[u8] = source.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = start_pos;
    while pos < len {
        let Some(rel) = find_hash_or_cr(&bytes[pos..]) else {
            break;
        };
        let hit_pos: usize = pos + rel;
        let byte: u8 = bytes[hit_pos];
        if byte == b'\r' {
            if hit_pos + 1 < len && bytes[hit_pos + 1] == b'\n' {
                return true;
            }
            pos = hit_pos + 1;
            continue;
        }
        if hit_pos + 1 >= len || bytes[hit_pos + 1] != FMT_BYTE_LBRACKET {
            pos = hit_pos + 1;
            continue;
        }
        if !may_start_hyperlane_attr(bytes, hit_pos + 2) {
            pos = hit_pos + 2;
            continue;
        }
        let Some(line_start) = leading_attr_line_start(bytes, hit_pos) else {
            pos = hit_pos + 2;
            continue;
        };
        let nl_pos: usize = find_line_end(bytes, hit_pos + 2);
        let has_nl: bool = nl_pos < len;
        if has_nl && bytes[nl_pos - 1] == b'\r' {
            return true;
        }
        let line: &str = &source[line_start..nl_pos];
        if format_hyperlane_attr_line_into(line, scratch) {
            return true;
        }
        pos = if has_nl { nl_pos + 1 } else { len };
    }
    false
}

/// Test wrapper forwarding to [`try_format_hyperlane_attributes_from`] at offset `0`.
///
/// # Arguments
///
/// - `&str` - Raw Rust source code.
/// - `&mut String` - Reusable scratch buffer.
///
/// # Returns
///
/// - `Option<(String, usize)>` - Formatted source and hit count when modified.
#[cfg(test)]
pub(crate) fn try_format_hyperlane_attributes_with_scratch(
    source: &str,
    scratch: &mut String,
) -> Option<(String, usize)> {
    try_format_hyperlane_attributes_from(source, 0, scratch)
}

/// Test wrapper forwarding to [`source_needs_hyperlane_attr_format_from`] at offset `0`.
///
/// # Arguments
///
/// - `&str` - Raw Rust source code.
/// - `&mut String` - Reusable scratch buffer.
///
/// # Returns
///
/// - `bool` - `true` when formatting would modify `source`.
#[cfg(test)]
pub(crate) fn source_needs_hyperlane_attr_format(source: &str, scratch: &mut String) -> bool {
    source_needs_hyperlane_attr_format_from(source, 0, scratch)
}

/// Runs `cargo fmt --all` (or `--all -- --check`) inside `workspace_dir`.
///
/// # Arguments
///
/// - `&Path` - Workspace directory containing `Cargo.toml`.
/// - `bool` - Whether to pass `--check`.
///
/// # Returns
///
/// - `io::Result<()>` - Execution status.
pub(crate) async fn run_workspace_cargo_fmt(workspace_dir: &Path, check: bool) -> io::Result<()> {
    let mut cmd: Command = Command::new(FMT_BIN_CARGO);
    cmd.current_dir(workspace_dir)
        .arg(FMT_ARG_FMT)
        .arg(FMT_ARG_ALL);
    if check {
        cmd.arg(FMT_ARG_DOUBLE_DASH).arg(FMT_ARG_CHECK);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let output: Output = cmd.output().await?;
    if !output.status.success() {
        let stderr: String = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(io::Error::other(format!(
            "{ERR_CARGO_FMT_FAILED}: {stderr}"
        )));
    }
    Ok(())
}

/// Recursively collects `.rs` files under `path` while skipping generated directories.
///
/// # Arguments
///
/// - `&Path` - Directory or file path to traverse.
/// - `&mut Vec<PathBuf>` - Output vector of Rust source paths.
///
/// # Returns
///
/// - `io::Result<()>` - Traversal result.
pub(crate) fn collect_rs_files(path: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if path.is_file() {
        if path.extension().and_then(OsStr::to_str) == Some(FMT_EXT_RS) {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    if !path.is_dir() {
        return Ok(());
    }
    for entry_res in fs::read_dir(path)? {
        let entry: DirEntry = entry_res?;
        let file_type: FileType = entry.file_type()?;
        let is_dir: bool = if file_type.is_symlink() {
            entry.path().is_dir()
        } else {
            file_type.is_dir()
        };
        if is_dir {
            let name: OsString = entry.file_name();
            if name
                .to_str()
                .is_some_and(|dir_name: &str| FMT_SKIP_DIRS.contains(&dir_name))
            {
                continue;
            }
            collect_rs_files(&entry.path(), out)?;
        } else if entry
            .file_name()
            .as_encoded_bytes()
            .ends_with(FMT_EXT_RS_SUFFIX)
        {
            out.push(entry.path());
        }
    }
    Ok(())
}

/// Normalizes a single-line Hyperlane attribute into `scratch` if `line` matches `#[<hyperlane_attr>(...)]` and changed.
///
/// # Arguments
///
/// - `&str` - Single source line.
/// - `&mut String` - Reusable scratch buffer populated with the normalized line when `true` is returned.
///
/// # Returns
///
/// - `bool` - `true` when `line` is a recognized single-line Hyperlane attribute whose normalized text differs from `line`.
fn format_hyperlane_attr_line_into(line: &str, scratch: &mut String) -> bool {
    let trimmed_start: &str = line.trim_start();
    let trimmed: &str = trimmed_start.trim_end();
    if !trimmed.ends_with(']') {
        return false;
    }
    let body: &str = &trimmed[2..trimmed.len() - 1];
    if !body.ends_with(')') {
        return false;
    }
    let Some(open_paren) = body.find('(') else {
        return false;
    };
    let raw_path: &str = body[..open_paren].trim();
    let attr_ident: &str = raw_path.rsplit("::").next().unwrap_or(raw_path).trim();
    if HYPERLANE_ATTR_NAMES.binary_search(&attr_ident).is_err() {
        return false;
    }
    let indent_len: usize = line.len() - trimmed_start.len();
    let indent: &str = &line[..indent_len];
    let raw_args: &str = &body[open_paren + 1..body.len() - 1];
    scratch.clear();
    scratch.reserve(line.len());
    scratch.push_str(indent);
    scratch.push_str("#[");
    scratch.push_str(raw_path);
    scratch.push('(');
    normalize_attr_arg_list_into(raw_args, scratch);
    scratch.push_str(")]");
    scratch.as_str() != line
}

/// Normalizes spacing around commas and outer parentheses in a single-line attribute argument list directly into `out`.
///
/// # Arguments
///
/// - `&str` - Raw argument slice inside `(...)`.
/// - `&mut String` - Destination string receiving the normalized argument list.
fn normalize_attr_arg_list_into(raw: &str, out: &mut String) {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut part_start: usize = 0;
    let mut emitted: usize = 0;
    let mut in_string: bool = false;
    let mut escaped: bool = false;
    let mut depth: usize = 0;
    for (idx, ch) in trimmed.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
            }
            '(' | '[' | '{' => {
                depth += 1;
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
            }
            ',' if depth == 0 => {
                let piece: &str = trimmed[part_start..idx].trim();
                if !piece.is_empty() {
                    if emitted > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(piece);
                    emitted += 1;
                }
                part_start = idx + 1;
            }
            _ => {}
        }
    }
    let tail: &str = trimmed[part_start..].trim();
    if !tail.is_empty() {
        if emitted > 0 {
            out.push_str(", ");
        }
        out.push_str(tail);
    }
}
