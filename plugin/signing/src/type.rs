/// Extracted `(key_id, timestamp, nonce, signature)` header slices from a single request scan.
pub(crate) type ExtractedSigningHeaders<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
);

/// Compiled 256-bit prefix filter metadata: `(byte1_mask, has_root, min_len)`.
pub(crate) type PrefixFilterMeta = ([u64; 4], bool, usize);
