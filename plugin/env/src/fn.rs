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
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b: &u8| b.is_ascii_alphanumeric() || *b == b'_')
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

/// Parses a double-quoted `.env` value with escape sequences, using a zero-loop fast path when unescaped.
///
/// # Arguments
///
/// - `&str` - Slice starting immediately after the opening `"`.
/// - `usize` - 1-based line number for error reporting.
///
/// # Returns
///
/// - `Result<String, EnvError>` - Unescaped value or syntax error.
#[inline]
pub(crate) fn parse_double_quoted(raw: &str, line: usize) -> Result<String, EnvError> {
    if !raw.as_bytes().contains(&ASCII_BACKSLASH) {
        let Some(end) = raw.find('"') else {
            return Err(EnvError::Syntax {
                line,
                reason: ERR_UNCLOSED_QUOTE.to_owned(),
            });
        };
        return Ok(raw[..end].to_owned());
    }
    let mut out: String = String::with_capacity(raw.len());
    let mut chars: Chars<'_> = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Ok(out);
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
    Err(EnvError::Syntax {
        line,
        reason: ERR_UNCLOSED_QUOTE.to_owned(),
    })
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
        let line_no: usize = idx + 1;
        let trimmed: &str = raw_line.trim_ascii();
        if trimmed.is_empty() || trimmed.as_bytes()[0] == b'#' {
            continue;
        }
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
        let val_trim: &str = val_raw.trim_ascii();
        let value: String = if let Some(after_sq) = val_trim.strip_prefix('\'') {
            let Some(end) = after_sq.find('\'') else {
                return Err(EnvError::Syntax {
                    line: line_no,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            after_sq[..end].to_owned()
        } else if let Some(after_dq) = val_trim.strip_prefix('"') {
            let unescaped: String = parse_double_quoted(after_dq, line_no)?;
            interpolate_with(&unescaped, |k: &str| out.get(k).map(String::as_str))
        } else {
            let no_comment: &str = match val_trim.find(" #") {
                Some(pos) => val_trim[..pos].trim_ascii_end(),
                None => val_trim,
            };
            interpolate_with(no_comment, |k: &str| out.get(k).map(String::as_str))
        };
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
        let line_no: usize = idx + 1;
        let trimmed: &str = raw_line.trim_ascii();
        if trimmed.is_empty() || trimmed.as_bytes()[0] == b'#' {
            continue;
        }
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
        let val_trim: &str = val_raw.trim_ascii();
        let value: String = if let Some(after_sq) = val_trim.strip_prefix('\'') {
            let Some(end) = after_sq.find('\'') else {
                return Err(EnvError::Syntax {
                    line: line_no,
                    reason: ERR_UNCLOSED_QUOTE.to_owned(),
                });
            };
            after_sq[..end].to_owned()
        } else if let Some(after_dq) = val_trim.strip_prefix('"') {
            let unescaped: String = parse_double_quoted(after_dq, line_no)?;
            interpolate_with(&unescaped, |k: &str| out.get(k).map(String::as_str))
        } else {
            let no_comment: &str = match val_trim.find(" #") {
                Some(pos) => val_trim[..pos].trim_ascii_end(),
                None => val_trim,
            };
            interpolate_with(no_comment, |k: &str| out.get(k).map(String::as_str))
        };
        let _: Option<String> = out.insert(key.to_owned(), value);
    }
    Ok(out)
}
