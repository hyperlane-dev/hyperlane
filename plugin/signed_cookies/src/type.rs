use super::*;

/// Result of verifying a single signed cookie value, returning either a [`VerifiedCookie`] or a [`CookieVerifyStatus`] failure.
pub type CookieVerifyResult = Result<VerifiedCookie, CookieVerifyStatus>;
