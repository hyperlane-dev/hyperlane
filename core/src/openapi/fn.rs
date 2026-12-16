/// Appends a JSON-escaped string literal (including quotes) to `out`.
///
/// # Arguments
///
/// - `&mut String` - Destination JSON buffer.
/// - `&str` - Raw string slice.
pub(crate) fn push_json_str(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code: u32 = c as u32;
                let hex: String = format!("\\u{code:04x}");
                out.push_str(&hex);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
