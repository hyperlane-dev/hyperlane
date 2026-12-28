use super::*;

/// Pair of compiled exact excluded paths (`small_linear_slice`, `optional_overflow_hash_set`).
pub(crate) type CompiledExcludedPaths = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// HTML rewrite result tuple `(rewritten_bytes, placeholders_replaced, tags_stamped)`.
pub(crate) type HtmlRewriteOutput = (Vec<u8>, u32, u32);

/// Effective per-request route decision `(mode, rewrite_placeholders, inject_script, inject_style, skip)`.
pub(crate) type ResolvedRoutePolicy = (NoncePolicyMode, bool, bool, bool, bool);
