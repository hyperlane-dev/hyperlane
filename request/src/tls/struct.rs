use super::*;

/// Ring-backed random source and private-key loader for explicit rustls [`CryptoProvider`] assembly.
#[derive(Debug)]
pub(crate) struct RingCryptoProvider;

/// Immutable custom TLS root certificate store paired with its precomputed 64-bit fingerprint.
#[derive(Clone, Debug)]
pub(crate) struct CachedRootStore {
    /// Custom trust anchor root certificate store.
    pub(crate) store: RootCertStore,
    /// Deterministic non-zero FNV-1a digest over all custom trust anchors.
    pub(crate) fingerprint: u64,
}
