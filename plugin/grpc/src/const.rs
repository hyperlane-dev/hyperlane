/// Canonical gRPC `Content-Type` header value.
pub const GRPC_CONTENT_TYPE: &str = "application/grpc";

/// Response header carrying the numeric gRPC status code.
pub const GRPC_STATUS_HEADER: &str = "grpc-status";

/// Response header carrying the percent-encoded gRPC error message.
pub const GRPC_MESSAGE_HEADER: &str = "grpc-message";

/// Request/response header identifying the gRPC payload compression coding.
pub const GRPC_ENCODING_HEADER: &str = "grpc-encoding";

/// Request header carrying the client-supplied RPC timeout budget.
pub const GRPC_TIMEOUT_HEADER: &str = "grpc-timeout";

/// Default maximum decoded gRPC message size (4 MiB).
pub const DEFAULT_GRPC_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// Length of the 5-byte gRPC Length-Prefixed-Message header.
pub const GRPC_FRAME_HEADER_LEN: usize = 5;

/// Default decompression scratch buffer size.
pub(crate) const GRPC_DECOMPRESS_BUF_SIZE: usize = 4096;

/// Compact stack buffer capacity for direct HTTP/1.1 gRPC wire assembly keeping futures inline.
pub(crate) const GRPC_WIRE_STACK_CAP: usize = 256;

/// First RFC 1952 gzip magic header byte (`0x1f`).
pub(crate) const GZIP_MAGIC_0: u8 = 0x1f;

/// Second RFC 1952 gzip magic header byte (`0x8b`).
pub(crate) const GZIP_MAGIC_1: u8 = 0x8b;

/// Minimum byte length of a valid RFC 1952 gzip member (10-byte header + 8-byte trailer).
pub(crate) const GZIP_MIN_LEN: usize = 18;

/// Maximum registered method count scanned linearly in [`GrpcRouter`] before hashing.
pub(crate) const GRPC_SMALL_METHODS_LIMIT: usize = 16;

/// Small-map linear scan capacity threshold avoiding hashing on compact HTTP request header maps.
pub(crate) const GRPC_SMALL_HEADER_MAP_CAP: usize = 16;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const GRPC_RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`GRPC_RECIP_DIV100_MUL`] multiplication.
pub(crate) const GRPC_RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const GRPC_FAST_DIV100_MAX: usize = u32::MAX as usize;

/// Gzip encoding header token (`"gzip"`).
pub(crate) const GRPC_ENC_GZIP: &str = "gzip";

/// Brotli encoding header token (`"br"`).
pub(crate) const GRPC_ENC_BR: &str = "br";

/// Deflate encoding header token (`"deflate"`).
pub(crate) const GRPC_ENC_DEFLATE: &str = "deflate";

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const GRPC_DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Stack buffer capacity for formatting `usize` content-length values.
pub(crate) const GRPC_LEN_STACK_BUF: usize = 20;

/// Prebuilt HTTP/1.1 gRPC `OK` (`grpc-status: 0`) response wire prefix up to `content-length`.
pub(crate) const GRPC_WIRE_OK_PREFIX: &[u8] = b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\ncontent-type: application/grpc\r\ngrpc-status: 0\r\ncontent-length: ";

/// Prebuilt HTTP/1.1 gRPC response wire prefix up to the `grpc-status` code.
pub(crate) const GRPC_WIRE_PREFIX: &[u8] =
    b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\ncontent-type: application/grpc\r\ngrpc-status: ";

/// Prebuilt HTTP/1.1 header segment introducing `content-length`.
pub(crate) const GRPC_WIRE_CL: &[u8] = b"\r\ncontent-length: ";

/// HTTP/1.1 double-CRLF header terminator preceding the framed gRPC payload.
pub(crate) const GRPC_WIRE_END: &[u8] = b"\r\n\r\n";

/// Two-character uppercase hexadecimal lookup table for fast percent-encoding.
pub(crate) const GRPC_HEX_UPPER_PAIR_LUT: &[u8; 512] = b"\
000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F\
202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F\
404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F\
606162636465666768696A6B6C6D6E6F707172737475767778797A7B7C7D7E7F\
808182838485868788898A8B8C8D8E8F909192939495969798999A9B9C9D9E9F\
A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF\
C0C1C2C3C4C5C6C7C8C9CACBCCCDCECFD0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF\
E0E1E2E3E4E5E6E7E8E9EAEBECEDEEEFF0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF";

/// Stack buffer capacity for single-pass percent-encoding of typical `grpc-message` error strings.
pub(crate) const GRPC_MSG_STACK_CAP: usize = 256;

/// Frozen HTTP/1.1 `405 Method Not Allowed` wire response for non-POST gRPC requests.
pub(crate) const GRPC_WIRE_405: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n";

/// 16-byte packed `u128` constant for `"application/grpc"` (native-endian).
pub(crate) const GRPC_CT_PREFIX_U128: u128 = u128::from_ne_bytes(*b"application/grpc");

/// 16-byte packed `u128` mask clearing the ASCII case bit (`0x20`) on letter positions of `"application/grpc"`.
pub(crate) const GRPC_CT_CASE_MASK_U128: u128 = u128::from_ne_bytes([
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20, 0x20,
]);

/// Pre-formatted numeric strings for canonical gRPC status codes `0..=16`.
pub(crate) const GRPC_STATUS_CODE_STRS: [&str; 17] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
];

/// Identity encoding token indicating uncompressed gRPC frames.
pub(crate) const GRPC_IDENTITY_ENCODING: &str = "identity";

/// Error text when a gRPC payload is truncated before the 5-byte frame header.
pub(crate) const ERR_GRPC_TRUNCATED_HEADER: &str = "Truncated gRPC frame header";

/// Error text when a gRPC payload has an invalid compression flag (`> 1`).
pub(crate) const ERR_GRPC_INVALID_FLAG: &str = "Invalid gRPC compression flag";

/// Error text when a gRPC payload declares a length exceeding the configured cap.
pub(crate) const ERR_GRPC_MSG_TOO_LARGE: &str = "gRPC message exceeds max_message_size";

/// Error text when a gRPC payload ends before the declared frame length.
pub(crate) const ERR_GRPC_TRUNCATED_BODY: &str = "Truncated gRPC frame payload";

/// Error text when a frame is flagged compressed without a supported `grpc-encoding`.
pub(crate) const ERR_GRPC_UNSUPPORTED_ENCODING: &str = "Unsupported or missing grpc-encoding";

/// Error text when a gRPC method path is not registered in [`GrpcRouter`].
pub(crate) const ERR_GRPC_UNIMPLEMENTED: &str = "gRPC method not implemented";

/// Error text when a gRPC handler exceeds the caller's `grpc-timeout` deadline.
pub(crate) const ERR_GRPC_DEADLINE_EXCEEDED: &str = "gRPC deadline exceeded";

/// ASCII digit zero byte (`0`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII percent byte (`%`).
pub(crate) const ASCII_PERCENT: u8 = b'%';

/// ASCII plus byte (`+`).
pub(crate) const ASCII_PLUS: u8 = b'+';

/// ASCII semicolon byte (`;`).
pub(crate) const ASCII_SEMICOLON: u8 = b';';

/// gRPC timeout unit byte for hours (`H`).
pub(crate) const TIMEOUT_UNIT_HOURS: u8 = b'H';

/// gRPC timeout unit byte for minutes (`M`).
pub(crate) const TIMEOUT_UNIT_MINUTES: u8 = b'M';

/// gRPC timeout unit byte for seconds (`S`).
pub(crate) const TIMEOUT_UNIT_SECONDS: u8 = b'S';

/// gRPC timeout unit byte for milliseconds (`m`).
pub(crate) const TIMEOUT_UNIT_MILLIS: u8 = b'm';

/// gRPC timeout unit byte for microseconds (`u`).
pub(crate) const TIMEOUT_UNIT_MICROS: u8 = b'u';

/// gRPC timeout unit byte for nanoseconds (`n`).
pub(crate) const TIMEOUT_UNIT_NANOS: u8 = b'n';

/// Inline storage capacity in 8-byte words (`128` bytes) for [`crate::InlineGrpcFuture`].
pub(crate) const GRPC_INLINE_FUT_WORDS: usize = 16;

/// SWAR low-bit lane constant for 8-byte ASCII safety checks.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane constant for 8-byte ASCII safety checks.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Precomputed SWAR broadcast of ASCII `'%'` (`0x25`) across all 8 lanes.
pub(crate) const SWAR_PERCENT_BROADCAST: u64 = SWAR_LO_ONES * (ASCII_PERCENT as u64);
