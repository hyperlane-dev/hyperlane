use super::*;

/// Result alias returned by JWKS verifier compilation, parsing, and initialization APIs.
pub type JwksVerifierResult<T> = Result<T, JwksVerifierError>;

/// Type-erased thread-safe attribute handle stored inside Hyperlane [`Context`] maps.
pub(crate) type ArcAnySendSync = Arc<dyn Any + Send + Sync>;

/// 256-bit byte prefilter mask packed across four 64-bit words.
pub(crate) type ByteMask256 = [u64; 4];

/// Zero-copy 3-part JWT segments `(signing_input, header_b64, payload_b64, sig_b64)`.
pub(crate) type JwtParts<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8]);

/// Exact bypass path storage split into small linear slice and optional hash set.
pub(crate) type BypassExactStorage = (Box<[Box<str>]>, Option<HashSet<Box<str>>>);
