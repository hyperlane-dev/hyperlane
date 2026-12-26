use super::*;

/// Decoded `Upload-Metadata` key-value list.
pub(crate) type MetadataPairs = Vec<(String, Vec<u8>)>;

/// Parsed `Upload-Checksum` header consisting of `(algorithm, decoded_digest_bytes)`.
pub(crate) type ParsedChecksum = (TusChecksumAlgorithm, Vec<u8>);
