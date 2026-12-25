use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..WAF_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated metric stripe index.
#[inline(always)]
pub(crate) fn current_waf_stripe() -> usize {
    WAF_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Decodes one ASCII hexadecimal digit byte into its 4-bit value (`0..=15`).
///
/// # Arguments
///
/// - `u8` - Candidate ASCII hex byte.
///
/// # Returns
///
/// - `Option<u8>` - Decoded nibble value or `None` for non-hex bytes.
#[inline(always)]
pub(crate) fn hex_nibble(byte: u8) -> Option<u8> {
    let val: u8 = HEX_DECODE_LUT[usize::from(byte)];
    if val != HEX_INVALID { Some(val) } else { None }
}

/// Normalizes a route prefix to always start with `/` and omit trailing slashes except for `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured prefix.
///
/// # Returns
///
/// - `String` - Normalized route prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed.is_empty() || trimmed == PATH_SLASH {
        return PATH_SLASH.to_owned();
    }
    let without_trailing: &str = trimmed.trim_end_matches(PATH_SLASH_CHAR);
    if without_trailing.starts_with(PATH_SLASH) {
        without_trailing.to_owned()
    } else {
        let mut out: String = String::with_capacity(without_trailing.len() + 1);
        out.push(PATH_SLASH_CHAR);
        out.push_str(without_trailing);
        out
    }
}

/// Checks whether `path` matches `normalized_prefix` at a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_prefix`].
///
/// # Returns
///
/// - `bool` - `true` when `path` is equal to or nested beneath `normalized_prefix`.
#[inline(always)]
pub(crate) fn prefix_matches(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == PATH_SLASH {
        return path.starts_with(PATH_SLASH);
    }
    let Some(rest) = path.strip_prefix(normalized_prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == PATH_SLASH_BYTE
}

/// Prebuilds the canonical HTTP/1.1 rejection response bytes for `config`.
///
/// # Arguments
///
/// - `&WafConfig` - Active WAF configuration.
///
/// # Returns
///
/// - `Vec<u8>` - Pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire(config: &WafConfig) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(config.get_reject_status().code())
        .set_header(CONTENT_TYPE, config.get_reject_content_type())
        .set_body(config.get_reject_body().clone());
    resp.build()
}

/// Stashes a synchronous WAF rejection marker in `ctx` for async wire flushing.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[inline(always)]
pub(crate) fn mark_waf_rejected(ctx: &mut Context) {
    let marker: ArcAnySendSync = Arc::clone(WAF_REJECTED_MARKER.get_or_init(|| Arc::new(true)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_WAF_REJECTED_MARKER.to_owned(), marker);
}

/// Consumes a previously stashed synchronous WAF rejection marker from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` if a synchronous rejection marker was present.
#[inline(always)]
pub(crate) fn take_waf_rejected(ctx: &mut Context) -> bool {
    ctx.get_mut_attributes()
        .remove(ATTR_WAF_REJECTED_MARKER)
        .is_some()
}
