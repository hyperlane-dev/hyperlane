/// Operating mode governing how [`TusEngine`](crate::TusEngine) handles TUS endpoint requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TusMode {
    /// Processes TUS protocol requests end-to-end and enforces offsets, limits, and checksums.
    #[default]
    Enforce,
    /// Evaluates TUS routing and records telemetry and [`TusDecisionRecord`](crate::TusDecisionRecord) without intercepting requests.
    Monitor,
}

/// Supported checksum algorithms for the TUS `checksum` extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TusChecksumAlgorithm {
    /// FIPS 180-4 SHA-256 digest (`"sha256"`).
    Sha256,
    /// IEEE 802.3 CRC-32 big-endian 4-byte checksum (`"crc32"`).
    Crc32,
}

/// Rejection category returned when a TUS request violates protocol rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TusRejectReason {
    /// Missing or unsupported `Tus-Resumable` header (`412 Precondition Failed`).
    UnsupportedVersion,
    /// Missing or invalid `Content-Type` on `PATCH` (`415 Unsupported Media Type`).
    UnsupportedMediaType,
    /// `Upload-Offset` did not match current stored offset (`409 Conflict`).
    OffsetConflict,
    /// `Upload-Checksum` digest did not match chunk bytes (`460 Checksum Mismatch`).
    ChecksumMismatch,
    /// Upload length or chunk size exceeded configured ceiling (`413 Payload Too Large`).
    PayloadTooLarge,
    /// Upload session ID did not exist or expired (`404 Not Found`).
    NotFound,
    /// Malformed TUS headers, metadata, or checksum algorithm (`400 Bad Request`).
    BadRequest,
    /// Unsupported HTTP method on TUS endpoint (`405 Method Not Allowed`).
    MethodNotAllowed,
    /// Active upload session table reached configured capacity (`503 Service Unavailable`).
    CapacityExceeded,
}

/// Lifecycle decision produced by [`TusEngine`](crate::TusEngine) for one HTTP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TusDecision {
    /// `OPTIONS` capability discovery response served (`204 No Content`).
    OptionsServed,
    /// `POST` created a new upload session (`201 Created`).
    Created,
    /// `HEAD` returned current upload offset and length (`200 OK`).
    HeadServed,
    /// `PATCH` appended a chunk to an in-progress upload (`204 No Content`).
    ChunkAppended,
    /// `POST` (`creation-with-upload`) or `PATCH` completed the upload (`201` or `204`).
    Completed,
    /// `DELETE` terminated an existing upload session (`204 No Content`).
    Terminated,
    /// Request failed TUS protocol validation in [`TusMode::Enforce`] mode.
    Rejected(TusRejectReason),
    /// Request matched the TUS endpoint in [`TusMode::Monitor`] mode without interception.
    Monitored,
    /// Request bypassed immediately because the runtime kill-switch was disabled.
    BypassedKillSwitch,
    /// Request did not match the configured TUS endpoint prefix.
    Skipped,
}

/// Configuration and initialization errors returned by [`TusEngine::compile`](crate::TusEngine::compile) and [`TusPlugin::init`](crate::TusPlugin::init).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TusError {
    /// Endpoint prefix was empty, did not start with `/`, or contained control/whitespace bytes.
    InvalidPrefix(String),
    /// Configured `max_upload_size` was zero.
    InvalidMaxUploadSize,
    /// Configured `max_chunk_size` was zero or exceeded `max_upload_size`.
    InvalidMaxChunkSize,
    /// Configured `max_active_uploads` was zero.
    InvalidMaxActiveUploads,
    /// Configured `error_content_type` was empty or contained forbidden control bytes.
    InvalidHeaderValue(String),
    /// [`TusPlugin::init`](crate::TusPlugin::init) was called more than once.
    AlreadyInitialized,
}
