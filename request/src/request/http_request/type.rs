use super::*;

/// Outcome of reading a single HTTP/1 response from a stream, tracking bytes read on error.
pub(crate) type ReadOnceResult =
    Result<(HttpResponse, Option<Vec<u8>>, bool), (RequestError, usize)>;
