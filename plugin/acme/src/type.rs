use super::*;

/// Lookup result returned by [`AcmeChallengeStore::lookup`].
pub(crate) type AcmeLookupHit = Option<Result<(Arc<str>, Arc<[u8]>), ()>>;
