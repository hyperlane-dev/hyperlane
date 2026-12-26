/// Forbidden printable ASCII bytes disallowed inside an RFC 9110 authority or host value.
pub(crate) const FORBIDDEN_AUTHORITY_BYTES: [u8; 15] = [
    b'@', b'/', b'\\', b'?', b'#', b',', b';', b'"', b'<', b'>', b'{', b'}', 0x7c, b'^', b'`',
];

/// Authority byte class marking forbidden control, non-ASCII, or delimiter bytes.
pub(crate) const AUTHORITY_CLASS_INVALID: u8 = 0;

/// Authority byte class marking ASCII decimal digits.
pub(crate) const AUTHORITY_CLASS_DIGIT: u8 = 2;

/// Authority byte class marking `:`, `[`, or `]`.
pub(crate) const AUTHORITY_CLASS_SPECIAL: u8 = 3;

/// Opening bracket byte starting an IPv6 literal authority.
pub(crate) const AUTHORITY_OPEN_BRACKET: u8 = b'[';

/// Closing bracket byte terminating an IPv6 literal authority.
pub(crate) const AUTHORITY_CLOSE_BRACKET: u8 = b']';

/// ASCII zero digit byte used when parsing authority ports.
pub(crate) const AUTHORITY_ZERO_DIGIT: u8 = b'0';

/// Lookup table classifying ASCII bytes for single-pass RFC 9110 authority validation.
pub(crate) const AUTHORITY_BYTE_CLASS: [u8; 256] = {
    let mut table: [u8; 256] = [AUTHORITY_CLASS_INVALID; 256];
    let mut byte: usize = 0x21;
    while byte < 0x7f {
        table[byte] = 1;
        byte += 1;
    }
    let mut digit: usize = b'0' as usize;
    while digit <= b'9' as usize {
        table[digit] = AUTHORITY_CLASS_DIGIT;
        digit += 1;
    }
    let mut idx: usize = 0;
    while idx < FORBIDDEN_AUTHORITY_BYTES.len() {
        table[FORBIDDEN_AUTHORITY_BYTES[idx] as usize] = AUTHORITY_CLASS_INVALID;
        idx += 1;
    }
    table[b':' as usize] = AUTHORITY_CLASS_SPECIAL;
    table[AUTHORITY_OPEN_BRACKET as usize] = AUTHORITY_CLASS_SPECIAL;
    table[AUTHORITY_CLOSE_BRACKET as usize] = AUTHORITY_CLASS_SPECIAL;
    table
};

/// Byte delimiting a quoted HTTP field member.
pub(crate) const HTTP_QUOTED_FIELD_QUOTE: u8 = b'"';

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
pub(crate) const PROTOCOL_SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
pub(crate) const PROTOCOL_SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR constant repeating the `\n` byte across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const PROTOCOL_SWAR_LF_MASK: u64 = PROTOCOL_SWAR_LO_ONES * (b'\n' as u64);

/// SWAR constant repeating `0x20` across all 8 lanes of a `u64` for control-byte detection.
pub(crate) const PROTOCOL_SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR constant repeating `0x7F` across all 8 lanes of a `u64` for DEL-byte detection.
pub(crate) const PROTOCOL_SWAR_DEL_MASK: u64 = PROTOCOL_SWAR_LO_ONES * 0x7f;

/// Maximum existing header count reused in place across consecutive multiplexed protocol requests.
pub(crate) const MAX_PROTOCOL_REUSED_HEADERS: usize = 16;

/// Byte escaping the next character inside a quoted HTTP field member.
pub(crate) const HTTP_QUOTED_FIELD_ESCAPE: u8 = b'\\';

/// Pseudo-header prefix used by HTTP/2 and HTTP/3 header maps.
pub(crate) const PSEUDO_HEADER_PREFIX: &str = ":";

/// The character separating the path from the query in a request target.
#[cfg(test)]
pub(crate) const QUESTION_MARK: char = '?';

/// The header naming the trailers section of a message.
pub(crate) const TRAILER_HEADER: &str = "trailer";

/// URI scheme used for cleartext HTTP.
pub(crate) const HTTP_SCHEME: &str = "http";

/// URI scheme used for TLS-protected HTTP.
pub(crate) const HTTPS_SCHEME: &str = "https";

/// Maximum size of a serialized response head accepted from the pipeline.
pub(crate) const RESPONSE_HEAD_MAX: usize = 16 * 1024;

/// The reason returned when a response head exceeds its bound.
pub(crate) const RESPONSE_HEAD_TOO_LONG: &str = "response head exceeds its bound";

/// The reason returned when the pipeline closed without writing a head.
pub(crate) const MISSING_RESPONSE_HEAD: &str = "response ended before a head was written";

/// The reason returned when a head announces a transfer coding the framing pump
/// cannot reproduce.
///
/// HTTP/2 and HTTP/3 do not carry a chunked body: the data frames are the
/// framing. Forwarding the chunk size lines as body bytes would hand the client
/// a body it must not have to decode, so the head is refused before any frame is
/// emitted and the stream can be reset with a real error.
pub(crate) const UNSUPPORTED_TRANSFER_ENCODING: &str =
    "response transfer-encoding is not supported on this protocol";

/// Static `text/html; charset=utf-8` media type for zero-allocation protocol header reuse.
pub(crate) const STATIC_CT_HTML_UTF8: &str = "text/html; charset=utf-8";

/// Static lowercase `x-content-type-options` header name for zero-allocation protocol encoding.
pub(crate) const STATIC_HDR_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// Static lowercase `x-frame-options` header name for zero-allocation protocol encoding.
pub(crate) const STATIC_HDR_X_FRAME_OPTIONS: &str = "x-frame-options";

/// Static lowercase `strict-transport-security` header name for zero-allocation protocol encoding.
pub(crate) const STATIC_HDR_HSTS: &str = "strict-transport-security";

/// The reason returned when a status line carries no code the protocol allows.
pub(crate) const INVALID_RESPONSE_STATUS: &str = "response head has an unusable status code";

/// The reason returned when a header line is not `name: value`.
pub(crate) const MALFORMED_RESPONSE_HEADER: &str = "response head has a malformed header line";

/// The reason returned when the body is shorter than the announced length.
pub(crate) const TRUNCATED_RESPONSE_BODY: &str =
    "response ended before the announced content length arrived";

/// The reason returned when the body runs past the announced length.
pub(crate) const OVERFLOWING_RESPONSE_BODY: &str =
    "response carried more bytes than the announced content length";

/// The reason returned when a send stream is gone before capacity is granted.
pub(crate) const MISSING_SEND_CAPACITY: &str =
    "the send stream was closed before capacity was granted";

/// The smallest status code a protocol can carry.
pub(crate) const MIN_STATUS_CODE: usize = 100;

/// The largest status code a protocol can carry.
pub(crate) const MAX_STATUS_CODE: usize = 999;

/// Pre-encoded HTTP/1.1 200 OK default response head prefix up to the content length value.
pub(crate) const FAST_PROTOCOL_H11_200_PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length:";

/// Pre-encoded HTTP/2 200 OK default response head prefix up to the content length value.
pub(crate) const FAST_PROTOCOL_H2_200_PREFIX: &[u8] = b"HTTP/2 200 OK\r\ncontent-length:";

/// Pre-encoded HTTP/3 200 OK default response head prefix up to the content length value.
pub(crate) const FAST_PROTOCOL_H3_200_PREFIX: &[u8] = b"HTTP/3 200 OK\r\ncontent-length:";

/// Pre-encoded default response head suffix emitted by `Response::build`.
pub(crate) const FAST_PROTOCOL_DEFAULT_SUFFIX: &[u8] =
    b"\r\nconnection:keep-alive\r\ncontent-type:text/html; charset=utf-8\r\n\r\n";

/// Pre-encoded HTTP/2 200 OK gRPC response head prefix up to the content length digits.
pub(crate) const FAST_PROTOCOL_H2_GRPC_PREFIX: &[u8] =
    b"HTTP/2 200 OK\r\ncontent-type: application/grpc\r\ngrpc-status: 0\r\ncontent-length: ";

/// Double-CRLF terminator closing fast-path gRPC response heads.
pub(crate) const FAST_PROTOCOL_GRPC_SUFFIX: &[u8] = b"\r\n\r\n";

/// The bare line feed byte.
pub(crate) const LF_U8: u8 = b'\n';

/// The carriage return byte.
pub(crate) const CR_U8: u8 = b'\r';

/// The line separator used when splitting an HTTP/1.1 head into lines.
pub(crate) const CRLF: &str = "\r\n";

/// The prefix every HTTP version string carries in a status line.
pub(crate) const HTTP_VERSION_PREFIX: &str = "HTTP/";

/// The separator between the tokens of a comma separated header value.
pub(crate) const COMMA_STR: &str = ",";

/// The line feed character used when trimming a head line.
#[cfg(test)]
pub(crate) const LF_CHAR: char = '\n';

/// The reason returned when a response head carries no version line.
pub(crate) const MISSING_RESPONSE_VERSION: &str = "response head has no version line";

/// The reason returned when a response head carries no status code.
pub(crate) const MISSING_RESPONSE_STATUS: &str = "response head has no status code";

/// The reason returned when a collected body disagrees with its declared length.
pub(crate) const CONTENT_LENGTH_MISMATCH: &str =
    "request body length does not match its content-length";

/// Cgroup v2 CPU bandwidth limit file path inside Linux containers.
#[cfg(any(target_os = "linux", test))]
pub(crate) const CGROUP_V2_CPU_MAX_PATH: &str = "/sys/fs/cgroup/cpu.max";

/// Cgroup v1 CPU quota file path inside legacy Linux containers.
#[cfg(any(target_os = "linux", test))]
pub(crate) const CGROUP_V1_CPU_QUOTA_PATH: &str = "/sys/fs/cgroup/cpu/cpu.cfs_quota_us";

/// Cgroup v1 CPU period file path inside legacy Linux containers.
#[cfg(any(target_os = "linux", test))]
pub(crate) const CGROUP_V1_CPU_PERIOD_PATH: &str = "/sys/fs/cgroup/cpu/cpu.cfs_period_us";

/// Two-digit ASCII decimal lookup table (`00`..`99`) for fast branch-minimal length formatting.
pub(crate) const PROTOCOL_DIGITS_200: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Unlimited quota marker inside Linux cgroup v2 `cpu.max`.
#[cfg(any(target_os = "linux", test))]
pub(crate) const CGROUP_MAX_TOKEN: &str = "max";
