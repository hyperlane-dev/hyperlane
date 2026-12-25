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

/// Static `text/plain` media type for zero-allocation protocol header reuse.
pub(crate) const STATIC_CT_PLAIN: &str = "text/plain";

/// Static `text/plain; charset=utf-8` media type for zero-allocation protocol header reuse.
pub(crate) const STATIC_CT_PLAIN_UTF8: &str = "text/plain; charset=utf-8";

/// Static `application/json` media type for zero-allocation protocol header reuse.
pub(crate) const STATIC_CT_JSON: &str = "application/json";

/// Static `application/grpc` media type for zero-allocation protocol header reuse.
pub(crate) const STATIC_CT_GRPC: &str = "application/grpc";

/// Static `application/problem+json; charset=utf-8` media type for zero-allocation protocol header reuse.
pub(crate) const STATIC_CT_PROBLEM_JSON_UTF8: &str = "application/problem+json; charset=utf-8";

/// Static `grpc-status` header name for zero-allocation gRPC protocol fast path.
pub(crate) const STATIC_GRPC_STATUS_HEADER: &str = "grpc-status";

/// Static `"0"` gRPC OK status value for zero-allocation gRPC protocol fast path.
pub(crate) const STATIC_GRPC_STATUS_OK: &str = "0";

/// Static lowercase `x-content-type-options` header name for zero-allocation H2 encoding.
pub(crate) const STATIC_HDR_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// Static lowercase `x-frame-options` header name for zero-allocation H2 encoding.
pub(crate) const STATIC_HDR_X_FRAME_OPTIONS: &str = "x-frame-options";

/// Static lowercase `strict-transport-security` header name for zero-allocation H2 encoding.
pub(crate) const STATIC_HDR_HSTS: &str = "strict-transport-security";

/// Static lowercase `x-request-id` header name for zero-allocation H2 encoding.
pub(crate) const STATIC_HDR_X_REQUEST_ID: &str = "x-request-id";

/// Static lowercase `x-cache` header name for zero-allocation H2 encoding.
pub(crate) const STATIC_HDR_X_CACHE: &str = "x-cache";

/// Static `nosniff` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_NOSNIFF: &str = "nosniff";

/// Static `*` wildcard header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_WILDCARD: &str = "*";

/// Static `no-cache` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_NO_CACHE: &str = "no-cache";

/// Static `no-store` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_NO_STORE: &str = "no-store";

/// Static `max-age=0` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_MAX_AGE_0: &str = "max-age=0";

/// Static `accept-encoding` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_ACCEPT_ENCODING: &str = "accept-encoding";

/// Static `origin` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_ORIGIN: &str = "origin";

/// Static `bytes` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_BYTES: &str = "bytes";

/// Static `deny` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_DENY: &str = "deny";

/// Static `sameorigin` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_SAMEORIGIN: &str = "sameorigin";

/// Static `br` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_BR: &str = "br";

/// Static `gzip` header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_GZIP: &str = "gzip";

/// Static `hyperlane` server header value for zero-allocation H2 encoding.
pub(crate) const STATIC_VAL_HYPERLANE: &str = "hyperlane";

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

/// Static decimal strings for small content lengths (`0..=256`) avoiding `HeaderValue` heap allocation.
pub(crate) const STATIC_CONTENT_LENGTHS: [&str; 257] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99", "100", "101", "102", "103", "104", "105", "106", "107", "108", "109", "110",
    "111", "112", "113", "114", "115", "116", "117", "118", "119", "120", "121", "122", "123",
    "124", "125", "126", "127", "128", "129", "130", "131", "132", "133", "134", "135", "136",
    "137", "138", "139", "140", "141", "142", "143", "144", "145", "146", "147", "148", "149",
    "150", "151", "152", "153", "154", "155", "156", "157", "158", "159", "160", "161", "162",
    "163", "164", "165", "166", "167", "168", "169", "170", "171", "172", "173", "174", "175",
    "176", "177", "178", "179", "180", "181", "182", "183", "184", "185", "186", "187", "188",
    "189", "190", "191", "192", "193", "194", "195", "196", "197", "198", "199", "200", "201",
    "202", "203", "204", "205", "206", "207", "208", "209", "210", "211", "212", "213", "214",
    "215", "216", "217", "218", "219", "220", "221", "222", "223", "224", "225", "226", "227",
    "228", "229", "230", "231", "232", "233", "234", "235", "236", "237", "238", "239", "240",
    "241", "242", "243", "244", "245", "246", "247", "248", "249", "250", "251", "252", "253",
    "254", "255", "256",
];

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
