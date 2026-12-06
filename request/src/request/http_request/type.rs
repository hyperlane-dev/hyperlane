use super::*;

/// Outcome of reading a single HTTP/1 response from a stream, tracking bytes read on error.
pub(crate) type ReadOnceResult =
    Result<(HttpResponse, Option<Vec<u8>>, bool), (RequestError, usize)>;

/// Parsed response payload returned by the stack-buffered single-read fast path.
pub(crate) type FastReadSuccess = (HttpResponse, Option<Vec<u8>>, bool);

/// Partial read with optional pre-parsed head, or transport failure returned by the stack-buffered fast path.
pub(crate) type FastReadFallback = Result<(Vec<u8>, Option<ParsedFinalHead>), RequestError>;

/// Outcome of the stack-buffered single-read fast path.
pub(crate) type FastReadOutcome = Result<Option<FastReadSuccess>, FastReadFallback>;
