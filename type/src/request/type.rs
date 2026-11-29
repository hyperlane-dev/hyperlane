use super::*;

/// An alias for `HashMapXxHash3_64<String, VecDeque<String>>`, representing all query parameters parsed from the request URL.
pub type RequestQuerys = HashMapXxHash3_64<String, VecDeque<String>>;

/// An alias for `HashMapXxHash3_64<String, VecDeque<String>>`, representing all headers sent with the HTTP request.
pub type RequestHeaders = HashMapXxHash3_64<String, VecDeque<String>>;

/// Parsed components of an HTTP request line: method, raw target, optional `?`/`#` offsets, and version.
pub(super) type ParsedHttpFirstLine<'a> =
    (Method, &'a str, Option<usize>, Option<usize>, HttpVersion);
