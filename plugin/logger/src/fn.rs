use super::*;

/// Appends a `u128` decimal integer directly into `out` using an uninitialized stack buffer and 2-digit LUT.
///
/// # Arguments
///
/// - `u128` - Non-negative integer to format.
/// - `&mut String` - Destination string buffer.
#[inline(always)]
pub(crate) fn push_u128_ascii(mut value: u128, out: &mut String) {
    let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] = [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
    let mut pos: usize = INT_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(LOGGER_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(LOGGER_DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(LOGGER_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(LOGGER_DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(ASCII_ZERO + value as u8);
    }
    let slice: &[u8] =
        unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), INT_STACK_BUF_LEN - pos) };
    out.push_str(unsafe { from_utf8_unchecked(slice) });
}

/// Appends an HTTP [`Method`] into `out`, skipping sanitization for known static methods.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
/// - `LogFormat` - Output wire format controlling sanitization rules for custom methods.
/// - `&mut String` - Destination string buffer.
#[inline(always)]
pub(crate) fn push_method_formatted(method: &Method, format: LogFormat, out: &mut String) {
    match method {
        Method::Get => out.push_str(GET),
        Method::Post => out.push_str(POST),
        Method::Put => out.push_str(PUT),
        Method::Delete => out.push_str(DELETE),
        Method::Patch => out.push_str(PATCH),
        Method::Head => out.push_str(HEAD),
        Method::Options => out.push_str(OPTIONS),
        Method::Connect => out.push_str(CONNECT),
        Method::Trace => out.push_str(TRACE),
        Method::Unknown(custom) => {
            if custom.is_empty() {
                out.push_str(METHOD_UNKNOWN);
            } else {
                match format {
                    LogFormat::Plain => push_sanitized_plain(custom, out),
                    LogFormat::Json => push_sanitized_json(custom, out),
                }
            }
        }
    }
}

/// Formats one HTTP access log line directly into `out` without `log::info!` or `fmt::Arguments` overhead.
///
/// # Arguments
///
/// - `LogFormat` - Output wire format (`Plain` or `Json`).
/// - `&Method` - Request HTTP method.
/// - `&str` - Request path.
/// - `usize` - Response HTTP status code.
/// - `u128` - Request latency in milliseconds.
/// - `&str` - Log target module path for JSON records.
/// - `&mut String` - Destination string buffer.
#[inline]
pub(crate) fn format_http_access_into(
    format: LogFormat,
    method: &Method,
    path: &str,
    status: usize,
    elapsed: u128,
    target: &str,
    out: &mut String,
) {
    let display_path: &str = if path.is_empty() { PATH_UNKNOWN } else { path };
    match format {
        LogFormat::Plain => {
            out.push_str(PLAIN_PREFIX_INFO);
            push_method_formatted(method, format, out);
            out.push(' ');
            push_sanitized_plain(display_path, out);
            out.push(' ');
            push_u128_ascii(status as u128, out);
            out.push(' ');
            push_u128_ascii(elapsed, out);
            out.push_str(ACCESS_LOG_MS_SUFFIX);
        }
        LogFormat::Json => {
            out.push_str(JSON_PREFIX_INFO);
            out.push_str(target);
            out.push_str(JSON_SEP_MESSAGE);
            push_method_formatted(method, format, out);
            out.push(' ');
            push_sanitized_json(display_path, out);
            out.push(' ');
            push_u128_ascii(status as u128, out);
            out.push(' ');
            push_u128_ascii(elapsed, out);
            out.push_str(ACCESS_LOG_MS_SUFFIX);
            out.push_str(JSON_SUFFIX);
        }
    }
}

/// Returns the prebuilt JSON prefix `{"level":"<LEVEL>","target":"` for `level`.
///
/// # Arguments
///
/// - `Level` - Record severity level.
///
/// # Returns
///
/// - `&'static str` - Pre-formatted JSON prefix.
#[inline(always)]
pub(crate) fn json_level_prefix(level: Level) -> &'static str {
    match level {
        Level::Error => JSON_PREFIX_ERROR,
        Level::Warn => JSON_PREFIX_WARN,
        Level::Info => JSON_PREFIX_INFO,
        Level::Debug => JSON_PREFIX_DEBUG,
        Level::Trace => JSON_PREFIX_TRACE,
    }
}

/// Returns the prebuilt plain-text level prefix (`"INFO "`, etc.) for `level`.
///
/// # Arguments
///
/// - `Level` - Record severity level.
///
/// # Returns
///
/// - `&'static str` - Pre-formatted plain level prefix.
#[inline(always)]
pub(crate) fn plain_level_prefix(level: Level) -> &'static str {
    match level {
        Level::Error => PLAIN_PREFIX_ERROR,
        Level::Warn => PLAIN_PREFIX_WARN,
        Level::Info => PLAIN_PREFIX_INFO,
        Level::Debug => PLAIN_PREFIX_DEBUG,
        Level::Trace => PLAIN_PREFIX_TRACE,
    }
}

/// Finds the first byte offset in `bytes` that requires plain-text log sanitization using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw UTF-8 input bytes.
///
/// # Returns
///
/// - `Option<usize>` - First byte index requiring sanitization, or `None` when clean.
#[inline]
pub(crate) fn find_first_plain_unsafe(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_tab: uint8x16_t = unsafe { vdupq_n_u8(b'\t') };
        let v_del: uint8x16_t = unsafe { vdupq_n_u8(0x7F) };
        loop {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let ctrl: uint8x16_t =
                unsafe { vbicq_u8(vcltq_u8(chunk, v_sp), vceqq_u8(chunk, v_tab)) };
            let hit: uint8x16_t = unsafe { vorrq_u8(ctrl, vceqq_u8(chunk, v_del)) };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_lo: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x20)) };
        let v_tab: __m128i = unsafe { _mm_set1_epi8(b'\t' as i8) };
        let v_del: __m128i = unsafe { _mm_set1_epi8(0x7F) };
        loop {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let ctrl: __m128i = unsafe {
                _mm_andnot_si128(
                    _mm_cmpeq_epi8(chunk, v_tab),
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_lo),
                )
            };
            let hit: __m128i = unsafe { _mm_or_si128(ctrl, _mm_cmpeq_epi8(chunk, v_del)) };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the first byte offset in `bytes` that requires JSON log escaping using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw UTF-8 input bytes.
///
/// # Returns
///
/// - `Option<usize>` - First byte index requiring JSON escaping, or `None` when clean.
#[inline]
pub(crate) fn find_first_json_unsafe(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_del: uint8x16_t = unsafe { vdupq_n_u8(0x7F) };
        let v_q: uint8x16_t = unsafe { vdupq_n_u8(ASCII_QUOTE) };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(ASCII_BACKSLASH) };
        loop {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t = unsafe {
                vorrq_u8(
                    vorrq_u8(vcltq_u8(chunk, v_sp), vceqq_u8(chunk, v_del)),
                    vorrq_u8(vceqq_u8(chunk, v_q), vceqq_u8(chunk, v_bs)),
                )
            };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_lo: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x20)) };
        let v_del: __m128i = unsafe { _mm_set1_epi8(0x7F) };
        let v_q: __m128i = unsafe { _mm_set1_epi8(ASCII_QUOTE as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(ASCII_BACKSLASH as i8) };
        loop {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(
                        _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_lo),
                        _mm_cmpeq_epi8(chunk, v_del),
                    ),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_q), _mm_cmpeq_epi8(chunk, v_bs)),
                )
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if b < 0x20 || b == ASCII_QUOTE || b == ASCII_BACKSLASH || b == 0x7f {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Reads the request arrival `Instant` from `ctx`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<Instant>` - Arrival timestamp, if recorded.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_logger_started_at(ctx: &Context) -> Option<Instant> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= 7 {
        for (k, v) in attrs.iter() {
            if k == ATTRIBUTE_STARTED_AT_MAP_KEY {
                return v.downcast_ref::<Instant>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTRIBUTE_STARTED_AT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Instant>())
        .copied()
}

/// Appends sanitized plain-text characters from `input` starting at known unsafe byte index `start`.
///
/// # Arguments
///
/// - `&str` - Raw input text.
/// - `usize` - Byte offset of the first control character requiring replacement.
/// - `&mut String` - Destination buffer receiving sanitized text.
#[inline]
pub(crate) fn push_sanitized_plain_from(input: &str, start: usize, out: &mut String) {
    out.push_str(&input[..start]);
    let bytes: &[u8] = input.as_bytes();
    let len: usize = bytes.len();
    let mut safe_start: usize = start;
    let mut idx: usize = start;
    while idx < len {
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
            let non_ascii: u64 = word & SWAR_HIGH_BITS;
            let below_space: u64 = word.wrapping_sub(SWAR_SPACE_BROADCAST) & SWAR_HIGH_BITS;
            let is_del: u64 = word.wrapping_add(SWAR_ONES_BROADCAST) & SWAR_HIGH_BITS;
            if ((non_ascii | below_space) | is_del) != 0 {
                break;
            }
            idx += 8;
        }
        if idx >= len {
            break;
        }
        let b: u8 = bytes[idx];
        if b < 0x80 {
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                if safe_start < idx {
                    out.push_str(&input[safe_start..idx]);
                }
                let esc: &str = match b {
                    b'\r' => ESCAPED_CR,
                    b'\n' => ESCAPED_LF,
                    0x1b => ESCAPED_ESC,
                    _ => " ",
                };
                out.push_str(esc);
                safe_start = idx + 1;
            }
            idx += 1;
        } else {
            let ch: char = input[idx..].chars().next().unwrap_or('\0');
            let ch_len: usize = ch.len_utf8();
            if ch.is_control() {
                if safe_start < idx {
                    out.push_str(&input[safe_start..idx]);
                }
                out.push(' ');
                safe_start = idx + ch_len;
            }
            idx += ch_len;
        }
    }
    if safe_start < len {
        out.push_str(&input[safe_start..]);
    }
}

/// Appends sanitized plain-text characters from `input` into `out` with zero-copy fast path for clean text.
///
/// # Arguments
///
/// - `&str` - Raw input text.
/// - `&mut String` - Destination buffer receiving sanitized text.
#[inline]
pub(crate) fn push_sanitized_plain(input: &str, out: &mut String) {
    let Some(start) = find_first_plain_unsafe(input.as_bytes()) else {
        out.push_str(input);
        return;
    };
    push_sanitized_plain_from(input, start, out);
}

/// Appends JSON-escaped and control-sanitized text from `input` into `out` with zero-copy fast path.
///
/// # Arguments
///
/// - `&str` - Raw text to embed inside a JSON string literal.
/// - `&mut String` - Destination buffer receiving escaped characters.
#[inline]
pub(crate) fn push_sanitized_json(input: &str, out: &mut String) {
    let bytes: &[u8] = input.as_bytes();
    let Some(start) = find_first_json_unsafe(bytes) else {
        out.push_str(input);
        return;
    };
    out.push_str(&input[..start]);
    let len: usize = bytes.len();
    let mut safe_start: usize = start;
    let mut idx: usize = start;
    while idx < len {
        let b: u8 = bytes[idx];
        if b < 0x80 {
            if b < 0x20 || b == ASCII_QUOTE || b == ASCII_BACKSLASH || b == 0x7f {
                if safe_start < idx {
                    out.push_str(&input[safe_start..idx]);
                }
                let esc: &str = match b {
                    ASCII_QUOTE => ESCAPED_QUOTE,
                    ASCII_BACKSLASH => ESCAPED_BACKSLASH,
                    b'\r' => ESCAPED_CR,
                    b'\n' => ESCAPED_LF,
                    b'\t' => ESCAPED_TAB,
                    0x1b => ESCAPED_ESC,
                    _ => " ",
                };
                out.push_str(esc);
                safe_start = idx + 1;
            }
            idx += 1;
        } else {
            let ch: char = input[idx..].chars().next().unwrap_or('\0');
            let ch_len: usize = ch.len_utf8();
            if ch.is_control() {
                if safe_start < idx {
                    out.push_str(&input[safe_start..idx]);
                }
                out.push(' ');
                safe_start = idx + ch_len;
            }
            idx += ch_len;
        }
    }
    if safe_start < len {
        out.push_str(&input[safe_start..]);
    }
}

/// Formats one [`Record`] directly into `out` without intermediate message allocations.
///
/// # Arguments
///
/// - `&Record<'_>` - Incoming log record.
/// - `LogFormat` - Output wire format.
/// - `&mut String` - Reusable destination line buffer.
#[inline]
pub(crate) fn format_log_record_into(record: &Record<'_>, format: LogFormat, out: &mut String) {
    match format {
        LogFormat::Plain => {
            out.push_str(plain_level_prefix(record.level()));
            if let Some(literal) = record.args().as_str() {
                push_sanitized_plain(literal, out);
            } else {
                let mut writer: PlainSanitizingWriter<'_> = PlainSanitizingWriter { out };
                let _: fmt::Result = fmt::write(&mut writer, *record.args());
            }
        }
        LogFormat::Json => {
            out.push_str(json_level_prefix(record.level()));
            push_sanitized_json(record.target(), out);
            out.push_str(JSON_SEP_MESSAGE);
            if let Some(literal) = record.args().as_str() {
                push_sanitized_json(literal, out);
            } else {
                let mut writer: JsonSanitizingWriter<'_> = JsonSanitizingWriter { out };
                let _: fmt::Result = fmt::write(&mut writer, *record.args());
            }
            out.push_str(JSON_SUFFIX);
        }
    }
}

/// Writes one pre-terminated log line to configured background file and console writers.
///
/// # Arguments
///
/// - `&mut Option<BufWriter<File>>` - Optional buffered file writer.
/// - `&mut Option<BufWriter<Stdout>>` - Optional buffered stdout writer.
/// - `&[u8]` - Pre-terminated UTF-8 log line bytes ending with `\n`.
#[inline(always)]
pub(crate) fn write_background_line(
    file_writer: &mut Option<BufWriter<File>>,
    stdout_writer: &mut Option<BufWriter<Stdout>>,
    bytes: &[u8],
) {
    if let Some(writer) = file_writer.as_mut() {
        let _: io::Result<()> = writer.write_all(bytes);
    }
    if let Some(writer) = stdout_writer.as_mut() {
        let _: io::Result<()> = writer.write_all(bytes);
    }
}

/// Flushes all active background file and console writers.
///
/// # Arguments
///
/// - `&mut Option<BufWriter<File>>` - Optional buffered file writer.
/// - `&mut Option<BufWriter<Stdout>>` - Optional buffered stdout writer.
#[inline(always)]
pub(crate) fn flush_background_writers(
    file_writer: &mut Option<BufWriter<File>>,
    stdout_writer: &mut Option<BufWriter<Stdout>>,
) {
    if let Some(writer) = file_writer.as_mut() {
        let _: io::Result<()> = writer.flush();
    }
    if let Some(writer) = stdout_writer.as_mut() {
        let _: io::Result<()> = writer.flush();
    }
}

/// Spawns the dedicated non-blocking background writer thread handling file and console I/O.
///
/// # Arguments
///
/// - `Option<File>` - Optional opened append-mode log file handle.
/// - `bool` - Whether records are also written to buffered standard output.
/// - `usize` - Bounded channel capacity before backpressure drops records.
///
/// # Returns
///
/// - `Result<SyncSender<WriterCommand>, String>` - Non-blocking sender handle or spawn error.
pub(crate) fn spawn_background_writer(
    file: Option<File>,
    console: bool,
    capacity: usize,
) -> Result<SyncSender<WriterCommand>, String> {
    let (tx, rx): (SyncSender<WriterCommand>, Receiver<WriterCommand>) =
        sync_channel(capacity.max(1));
    let _: JoinHandle<()> = Builder::new()
        .name(LOGGER_WRITER_THREAD_NAME.to_owned())
        .spawn(move || {
            let mut file_writer: Option<BufWriter<File>> =
                file.map(|opened: File| BufWriter::with_capacity(LOGGER_FILE_BUFFER_BYTES, opened));
            let mut stdout_writer: Option<BufWriter<Stdout>> = if console {
                Some(BufWriter::with_capacity(
                    LOGGER_STDOUT_BUFFER_BYTES,
                    stdout(),
                ))
            } else {
                None
            };
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    WriterCommand::Line(line) => {
                        write_background_line(
                            &mut file_writer,
                            &mut stdout_writer,
                            line.as_bytes(),
                        );
                        while let Ok(next_cmd) = rx.try_recv() {
                            match next_cmd {
                                WriterCommand::Line(next_line) => {
                                    write_background_line(
                                        &mut file_writer,
                                        &mut stdout_writer,
                                        next_line.as_bytes(),
                                    );
                                }
                                WriterCommand::Flush(ack) => {
                                    flush_background_writers(&mut file_writer, &mut stdout_writer);
                                    let _: Result<(), TrySendError<()>> = ack.try_send(());
                                }
                            }
                        }
                        flush_background_writers(&mut file_writer, &mut stdout_writer);
                    }
                    WriterCommand::Flush(ack) => {
                        flush_background_writers(&mut file_writer, &mut stdout_writer);
                        let _: Result<(), TrySendError<()>> = ack.try_send(());
                    }
                }
            }
            flush_background_writers(&mut file_writer, &mut stdout_writer);
        })
        .ok()
        .ok_or(ERROR_SPAWN_WRITER_THREAD)
        .map_err(str::to_owned)?;
    Ok(tx)
}
