/// Validation or parsing error produced by [`MultipartPlugin::parse`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MultipartError {
    /// Missing or invalid `boundary=...` parameter in `Content-Type`.
    MissingBoundary,
    /// Malformed RFC 7578 multipart framing or part headers.
    MalformedBody,
    /// Total request body exceeded `max_total_bytes`.
    TotalTooLarge,
    /// Number of parts exceeded `max_parts`.
    TooManyParts,
    /// Number of file uploads exceeded `max_files`.
    TooManyFiles,
    /// Individual uploaded file exceeded `max_file_bytes`.
    FileTooLarge,
    /// Individual form text field exceeded `max_field_bytes`.
    FieldTooLarge,
    /// Uploaded file MIME type was not in `allowed_mime_prefixes`.
    DisallowedMime,
}
