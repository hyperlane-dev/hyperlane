/// Two-digit ASCII decimal lookup table for fast integer formatting.
pub(crate) const DIGITS_200: &[u8; 200] = b"\
00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Pre-encoded content-length field prefix after a custom status line.
pub(crate) const FAST_CL_PREFIX: &[u8] = b"\r\ncontent-length:";

/// Pre-encoded HTTP/2 200 OK status line.
pub(crate) const FAST_HTTP2_200_LINE: &[u8] = b"HTTP/2 200 OK\r\n";

/// Pre-encoded HTTP/3 200 OK status line.
pub(crate) const FAST_HTTP3_200_LINE: &[u8] = b"HTTP/3 200 OK\r\n";

/// Pre-encoded HTTP/1.1 200 OK status line.
pub(crate) const FAST_HTTP11_200_LINE: &[u8] = b"HTTP/1.1 200 OK\r\n";

/// Pre-encoded HTTP/2 200 OK status line and content-length field prefix.
pub(crate) const FAST_HTTP2_200_CL_PREFIX: &[u8] = b"HTTP/2 200 OK\r\ncontent-length:";

/// Pre-encoded HTTP/3 200 OK status line and content-length field prefix.
pub(crate) const FAST_HTTP3_200_CL_PREFIX: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:";

/// Pre-encoded HTTP/1.1 200 OK status line and content-length field prefix.
pub(crate) const FAST_HTTP11_200_CL_PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length:";

/// Static default `Content-Type` header value avoiding runtime `OnceLock` overhead.
pub(crate) const DEFAULT_CONTENT_TYPE_VALUE: &str = "text/html; charset=utf-8";

/// Pre-encoded `content-length:` header prefix.
pub(crate) const FAST_CONTENT_LENGTH_PREFIX: &[u8] = b"content-length:";

/// Pre-encoded default keep-alive and text/html headers terminating the fast-path head.
pub(crate) const FAST_DEFAULT_HEADERS_SUFFIX: &[u8] =
    b"\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n";

/// Pre-encoded zero-length `content-length:0\r\n` header line.
pub(crate) const FAST_CONTENT_LENGTH_ZERO_LINE: &[u8] = b"content-length:0\r\n";

/// Pre-encoded default `Content-Type` header line.
pub(crate) const FAST_DEFAULT_CONTENT_TYPE_LINE: &[u8] =
    b"content-type:text/html; charset=utf-8\r\n";

/// Pre-encoded default keep-alive header line.
pub(crate) const FAST_CONNECTION_KEEP_ALIVE_LINE: &[u8] = b"connection:keep-alive\r\n";

/// Maximum validated `(name, value)` header pairs cached on the stack during response serialization.
pub(crate) const RESPONSE_INLINE_HEADER_CAP: usize = 32;
