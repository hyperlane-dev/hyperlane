/// Extracted `(key_id, timestamp, nonce, signature)` header slices from a single request scan.
pub(crate) type ExtractedSigningHeaders<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
);
