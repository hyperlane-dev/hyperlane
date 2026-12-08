use super::*;

/// Parses an ASCII unsigned base-10 integer without generic radix parsing overhead.
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII decimal digit slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64`, or `None` on empty/non-digit/overflow input.
#[inline(always)]
pub(crate) fn parse_u64_ascii(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(u64::from(b - ASCII_ZERO))?;
    }
    Some(acc)
}

/// Validates an environment variable key (`[A-Za-z_][A-Za-z0-9_]*`).
///
/// # Arguments
///
/// - `&str` - Candidate key name.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline(always)]
pub(crate) fn is_valid_key(key: &str) -> bool {
    let bytes: &[u8] = key.as_bytes();
    if bytes.is_empty() || !KEY_START_LUT[bytes[0] as usize] {
        return false;
    }
    bytes[1..].iter().all(|b: &u8| KEY_CONT_LUT[*b as usize])
}

/// Strips an inline `" #..."` comment from an unquoted `.env` value without Two-Way search overhead.
///
/// # Arguments
///
/// - `&str` - Trimmed unquoted value slice.
///
/// # Returns
///
/// - `&str` - Value slice with any trailing `" #..."` comment removed.
#[inline(always)]
pub(crate) fn strip_inline_comment(val: &str) -> &str {
    let bytes: &[u8] = val.as_bytes();
    let mut i: usize = 1;
    while i < bytes.len() {
        if bytes[i] == b'#' && bytes[i - 1] == b' ' {
            return val[..i - 1].trim_ascii_end();
        }
        i += 1;
    }
    val
}

/// Expands `${VAR}` placeholders using `lookup` and OS environment variables in a single scan.
///
/// # Arguments
///
/// - `&str` - Raw value text.
/// - `F` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `String` - Interpolated string.
#[inline]
pub(crate) fn interpolate_with<'a, F>(raw: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    if !raw.as_bytes().contains(&ASCII_DOLLAR) {
        return raw.to_owned();
    }
    let Some(first_idx) = raw.find(INTERP_OPEN) else {
        return raw.to_owned();
    };
    let mut out: String = String::with_capacity(raw.len());
    out.push_str(&raw[..first_idx]);
    let mut rest: &str = &raw[first_idx + 2..];
    loop {
        if let Some(close) = rest.find('}') {
            let key: &str = rest[..close].trim_ascii();
            if let Some(val) = lookup(key) {
                out.push_str(val);
            } else if let Ok(val) = env::var(key) {
                out.push_str(&val);
            }
            rest = &rest[close + 1..];
        } else {
            out.push_str(INTERP_OPEN);
            break;
        }
        let Some(next_idx) = rest.find(INTERP_OPEN) else {
            break;
        };
        out.push_str(&rest[..next_idx]);
        rest = &rest[next_idx + 2..];
    }
    out.push_str(rest);
    out
}

/// Expands `${VAR}` placeholders on a `Cow<str>` without re-allocating owned strings that have no `$`.
///
/// # Arguments
///
/// - `Cow<'b, str>` - Borrowed or owned unescaped value.
/// - `F` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `String` - Final interpolated value.
#[inline(always)]
pub(crate) fn interpolate_cow<'a, 'b, F>(raw: Cow<'b, str>, lookup: F) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    if !raw.as_bytes().contains(&ASCII_DOLLAR) {
        return raw.into_owned();
    }
    interpolate_with(raw.as_ref(), lookup)
}

/// Parses a double-quoted `.env` value returning a zero-copy borrow when no escapes appear.
///
/// # Arguments
///
/// - `&'a str` - Slice starting immediately after the opening `"`.
/// - `usize` - 1-based line number for error reporting.
///
/// # Returns
///
/// - `Result<Cow<'a, str>, EnvError>` - Borrowed or unescaped value, or syntax error.
#[inline]
pub(crate) fn parse_double_quoted(raw: &str, line: usize) -> Result<Cow<'_, str>, EnvError> {
    let bytes: &[u8] = raw.as_bytes();
    let mut i: usize = 0;
    while i < bytes.len() {
        let b: u8 = bytes[i];
        if b == b'"' {
            return Ok(Cow::Borrowed(&raw[..i]));
        }
        if b == ASCII_BACKSLASH {
            let mut out: String = String::with_capacity(raw.len());
            out.push_str(&raw[..i]);
            let mut chars: Chars<'_> = raw[i..].chars();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    return Ok(Cow::Owned(out));
                }
                if ch == '\\' {
                    let Some(esc) = chars.next() else {
                        return Err(EnvError::Syntax {
                            line,
                            reason: ERR_UNCLOSED_QUOTE.to_owned(),
                        });
                    };
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                } else {
                    out.push(ch);
                }
            }
            return Err(EnvError::Syntax {
                line,
                reason: ERR_UNCLOSED_QUOTE.to_owned(),
            });
        }
        i += 1;
    }
    Err(EnvError::Syntax {
        line,
        reason: ERR_UNCLOSED_QUOTE.to_owned(),
    })
}

/// Splits and validates one non-empty, non-comment `.env` line into `(key, trimmed_raw_value)`.
///
/// # Arguments
///
/// - `&'a str` - Raw trimmed non-empty line.
/// - `usize` - 1-based line number for error reporting.
///
/// # Returns
///
/// - `Result<(&'a str, &'a str), EnvError>` - Validated key slice and trimmed raw value slice.
#[inline(always)]
pub(crate) fn split_env_key_value(trimmed: &str, line_no: usize) -> Result<(&str, &str), EnvError> {
    let body: &str = trimmed
        .strip_prefix(EXPORT_PREFIX)
        .unwrap_or(trimmed)
        .trim_ascii_start();
    let Some((key_raw, val_raw)) = body.split_once('=') else {
        return Err(EnvError::Syntax {
            line: line_no,
            reason: ERR_MISSING_EQ.to_owned(),
        });
    };
    let key: &str = key_raw.trim_ascii();
    if !is_valid_key(key) {
        return Err(EnvError::Syntax {
            line: line_no,
            reason: ERR_INVALID_KEY.to_owned(),
        });
    }
    Ok((key, val_raw.trim_ascii()))
}

/// Parses one trimmed raw `.env` value slice into an owned `String` with quote, comment, and `${VAR}` handling.
///
/// # Arguments
///
/// - `&str` - Trimmed raw value slice after `=`.
/// - `usize` - 1-based line number for error reporting.
/// - `F` - Lookup function returning already-parsed values by key.
///
/// # Returns
///
/// - `Result<String, EnvError>` - Final parsed value string or syntax error.
#[inline(always)]
pub(crate) fn parse_env_value<'a, F>(
    val_trim: &str,
    line_no: usize,
    lookup: F,
) -> Result<String, EnvError>
where
    F: Fn(&str) -> Option<&'a str>,
{
    match val_trim.as_bytes().first().copied() {
        Some(b'\'') => {
            let after_sq: &str = &val_trim[1..];
            let Some(end) = after_sq.as_bytes().iter().position(|b: &u8| *b == b'\'') else {
                return Err(EnvError::Syntax {
                    line: line_no,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            Ok(after_sq[..end].to_owned())
        }
        Some(b'"') => {
            let unescaped: Cow<'_, str> = parse_double_quoted(&val_trim[1..], line_no)?;
            Ok(interpolate_cow(unescaped, lookup))
        }
        _ => {
            let no_comment: &str = strip_inline_comment(val_trim);
            Ok(interpolate_cow(Cow::Borrowed(no_comment), lookup))
        }
    }
}

/// Parses `.env` text directly into `out` without allocating an intermediate `BTreeMap`.
///
/// # Arguments
///
/// - `&str` - `.env` document content.
/// - `&mut HashMapXxHash3_64<String, String>` - Destination O(1) map updated in place.
///
/// # Returns
///
/// - `Result<(), EnvError>` - `Ok(())` on success or syntax error.
pub(crate) fn parse_dotenv_into_map(
    content: &str,
    out: &mut HashMapXxHash3_64<String, String>,
) -> Result<(), EnvError> {
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed: &str = raw_line.trim_ascii();
        if trimmed.is_empty() || trimmed.as_bytes()[0] == b'#' {
            continue;
        }
        let line_no: usize = idx + 1;
        let (key, val_trim): (&str, &str) = split_env_key_value(trimmed, line_no)?;
        let value: String =
            parse_env_value(val_trim, line_no, |k: &str| out.get(k).map(String::as_str))?;
        let _: Option<String> = out.insert(key.to_owned(), value);
    }
    Ok(())
}

/// Parses `.env` text into an ordered key-value map supporting quotes, `export`, comments, and `${VAR}`.
///
/// # Arguments
///
/// - `&str` - `.env` document content.
///
/// # Returns
///
/// - `Result<BTreeMap<String, String>, EnvError>` - Parsed key-value map or syntax error.
pub fn parse_dotenv(content: &str) -> Result<BTreeMap<String, String>, EnvError> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed: &str = raw_line.trim_ascii();
        if trimmed.is_empty() || trimmed.as_bytes()[0] == b'#' {
            continue;
        }
        let line_no: usize = idx + 1;
        let (key, val_trim): (&str, &str) = split_env_key_value(trimmed, line_no)?;
        let value: String =
            parse_env_value(val_trim, line_no, |k: &str| out.get(k).map(String::as_str))?;
        let _: Option<String> = out.insert(key.to_owned(), value);
    }
    Ok(out)
}
