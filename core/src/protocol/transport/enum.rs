use super::*;

/// Active TLS record processing backend for [`TlsTransport`].
pub(crate) enum TlsSession {
    /// Zero-allocation in-place TLS 1.3 AEAD engine backed by extracted traffic secrets.
    Direct(Box<Tls13Direct>),
    /// Fallback unbuffered rustls connection for TLS 1.2 or non-extractable configurations.
    Unbuffered(Box<UnbufferedServerConnection>),
}
