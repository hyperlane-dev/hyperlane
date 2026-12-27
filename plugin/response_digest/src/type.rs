use super::*;

/// Pair of parsed RFC 9530 `Want-Repr-Digest` and `Want-Content-Digest` preferences.
pub(crate) type ParsedWantPair = (WantDigestPreference, WantDigestPreference);

/// Negotiated algorithm emission decision `(emit_sha256, emit_sha512)`.
pub(crate) type AlgDecision = (bool, bool);

/// Uninitialized stack buffer holding a formatted RFC 9530 digest header value.
pub(crate) type DigestHeaderStack = [MaybeUninit<u8>; DIGEST_HEADER_STACK_CAP];

/// Uninitialized stack buffer holding a 44-byte Base64-encoded SHA-256 digest.
pub(crate) type Sha256B64Stack = [MaybeUninit<u8>; SHA256_B64_LEN];

/// Uninitialized stack buffer holding an 88-byte Base64-encoded SHA-512 digest.
pub(crate) type Sha512B64Stack = [MaybeUninit<u8>; SHA512_B64_LEN];

/// Resolved path rule target `(rule_label, &CompiledDigestPolicy, matched_custom_rule)`.
pub(crate) type ResolvedPolicy<'a> = (&'a str, &'a CompiledDigestPolicy, bool);

/// Single-pass response header scan `(content_type, has_repr_digest, has_content_digest, has_mixed_case_digest)`.
pub(crate) type ResponseHeaderScan<'a> = (Option<&'a str>, bool, bool, bool);

/// Small-slice / hash-set partition for exact path exclusions.
pub(crate) type ExactPathPartition = (Box<[Box<str>]>, Option<HashSetXxHash3_64<Box<str>>>);

/// Small-slice / hash-map partition for exact path rules.
pub(crate) type ExactRulePartition = (
    Box<[(Box<str>, CompiledExactRule)]>,
    Option<HashMapXxHash3_64<Box<str>, CompiledExactRule>>,
);
