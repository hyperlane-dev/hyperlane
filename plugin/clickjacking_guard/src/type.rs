use super::*;

/// Result alias for `hyperlane-plugin-clickjacking-guard` compilation and initialization APIs.
pub(crate) type ClickjackingGuardResult<T> = Result<T, ClickjackingGuardError>;

/// Compiled exact string storage pair `(linear_small, hash_set_opt)`.
pub(crate) type CompiledStringSet = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Prebuilt prefix prefilter pair `(first_byte_mask, has_root_entry, min_len)`.
pub(crate) type PrefixFilterMeta = ([u64; 4], bool, usize);

/// Normalized allowed origin entry `(scheme_https, host_or_dot_suffix, port_opt, is_wildcard, canonical_str)`.
pub(crate) type NormalizedOriginEntry = (bool, Box<str>, Option<u16>, bool, String);

/// Byte range `(start, end)` of an existing `frame-ancestors` directive inside a CSP header value.
pub(crate) type CspDirectiveSpan = (usize, usize);

/// Extracted origin components `(is_https, host_slice, port_opt)` from an `Origin` or `Referer` header.
pub(crate) type ParsedOriginParts<'a> = (bool, &'a str, Option<u16>);
