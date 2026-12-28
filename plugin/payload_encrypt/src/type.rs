use super::*;

/// Result alias returned by payload encryption compilation and lifecycle APIs.
pub type PayloadEncryptResult<T> = Result<T, PayloadEncryptError>;

/// Pre-frozen HTTP/1.1 `(full_wire, head_wire)` response buffer pair.
pub(crate) type FrozenWirePair = (Arc<[u8]>, Arc<[u8]>);

/// Parsed `X-Payload-Enc` envelope header metadata `(kid, optional_wire_mode)`.
pub(crate) type ParsedEnvelope<'a> = (&'a str, Option<PayloadWireMode>);

/// Single-pass scanned request headers `(enc_header, nonce_header, tenant_header)`.
pub(crate) type ScannedEncryptHeaders<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

/// Decrypted request payload metadata `(plaintext, kid, used_grace_key, wire_mode)`.
pub(crate) type DecryptedRequestPayload = (Vec<u8>, String, bool, PayloadWireMode);
