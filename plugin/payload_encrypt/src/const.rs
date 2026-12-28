/// Default HTTP header carrying the payload encryption envelope (`v1;kid=<id>;alg=chacha20poly1305`).
pub const HEADER_PAYLOAD_ENC: &str = "x-payload-enc";

/// Default HTTP header carrying the Base64URL-encoded 96-bit AEAD nonce.
pub const HEADER_PAYLOAD_NONCE: &str = "x-payload-nonce";

/// Optional response diagnostic header carrying the payload encryption outcome label.
pub const HEADER_PAYLOAD_ENC_STATUS: &str = "x-payload-enc-status";

/// Context attribute key storing [`PayloadEncryptSummary`](crate::PayloadEncryptSummary).
pub const ATTR_PAYLOAD_ENCRYPT_SUMMARY: &str = "hyperlane_plugin_payload_encrypt_summary";

/// Canonical envelope protocol version token (`v1`).
pub const PAYLOAD_ENC_VERSION_V1: &str = "v1";

/// Canonical AEAD algorithm identifier token (`chacha20poly1305`).
pub const PAYLOAD_ENC_ALG_CHACHA20_POLY1305: &str = "chacha20poly1305";

/// ChaCha20-Poly1305 symmetric key length in bytes (`256` bits).
pub const AEAD_KEY_LEN: usize = 32;

/// ChaCha20-Poly1305 nonce length in bytes (`96` bits).
pub const AEAD_NONCE_LEN: usize = 12;

/// Poly1305 authentication tag length in bytes (`128` bits).
pub const AEAD_TAG_LEN: usize = 16;

/// Default maximum permitted incoming encrypted body length in bytes (`1 MiB`).
pub const DEFAULT_MAX_CIPHERTEXT_BYTES: usize = 1_048_576;

/// Default anti-replay sliding-window duration in seconds (`5` minutes).
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 300;

/// Default number of tracked nonces per replay-guard shard (`64` x `32` shards = `2048` entries).
pub const DEFAULT_REPLAY_SHARD_CAPACITY: usize = 64;

/// Default `Content-Type` header emitted on frozen payload-encrypt rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default body emitted on `400 Bad Request` missing or malformed envelope rejections.
pub const DEFAULT_BODY_BAD_REQUEST: &str = "Malformed or missing encrypted payload envelope";

/// Default body emitted on `401 Unauthorized` authentication, unknown-key, or replay rejections.
pub const DEFAULT_BODY_UNAUTHORIZED: &str =
    "Payload decryption authentication or replay check failed";

/// Default body emitted on `413 Payload Too Large` ciphertext cap rejections.
pub const DEFAULT_BODY_TOO_LARGE: &str = "Encrypted payload exceeds maximum permitted size";

/// Default body emitted on `422 Unprocessable Entity` wire-decoding rejections.
pub const DEFAULT_BODY_UNPROCESSABLE: &str = "Encrypted payload wire encoding is invalid";

/// Preformatted internal [`Context`](hyperlane::Context) map key for [`crate::PayloadEncryptSummary`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str =
    "External(\"hyperlane_plugin_payload_encrypt_summary\")";

/// Preformatted internal [`Context`](hyperlane::Context) map key staging a synchronous rejection.
pub(crate) const ATTR_PENDING_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_payload_encrypt_pending_reject\")";

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Number of cache-line-aligned replay-nonce guard shards (`32`).
pub(crate) const REPLAY_SHARD_COUNT: usize = 32;

/// Maximum map capacity scanned linearly to avoid SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Exact-path count threshold switching from linear slice scan to `HashSetXxHash3_64`.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Maximum permitted `kid` identifier length in bytes (`64`).
pub(crate) const MAX_KID_LEN: usize = 64;

/// Maximum decimal `u64` stack formatting buffer capacity (`20` digits).
pub(crate) const U64_STACK_CAP: usize = 20;

/// Unpadded Base64URL character length of a 12-byte AEAD nonce (`16` ASCII bytes).
pub(crate) const NONCE_B64URL_LEN: usize = 16;

/// Unit separator byte (`0x1F`) delimiting method, path, and tenant in streaming AAD.
pub(crate) const AAD_SEPARATOR: u8 = 0x1F;

/// RFC 8439 ChaCha20 initial state constants (`"expand 32-byte k"`).
pub(crate) const CHACHA20_CONSTANTS: [u32; 4] =
    [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// RFC 4648 URL-safe Base64 encoding alphabet (no padding).
pub(crate) const B64URL_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Invalid marker byte in [`B64URL_DECODE_TABLE`].
pub(crate) const B64URL_INVALID: u8 = 0xFF;

/// 256-byte lookup table decoding RFC 4648 URL-safe Base64 ASCII bytes to `0..=63`.
pub(crate) const B64URL_DECODE_TABLE: [u8; 256] = {
    let mut lut: [u8; 256] = [B64URL_INVALID; 256];
    let mut i: usize = 0;
    while i < 64 {
        lut[B64URL_ENCODE_TABLE[i] as usize] = i as u8;
        i += 1;
    }
    lut
};

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"\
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

/// Extra RFC 9110 HTTP token punctuation bytes beyond ASCII alphanumerics.
pub(crate) const HTTP_TOKEN_EXTRA_BYTES: &[u8] = b"!#$%&'*+-.^_`|~";

/// Envelope `kid=` parameter prefix.
pub(crate) const ENV_KID_PREFIX: &str = "kid=";

/// Envelope `alg=` parameter prefix.
pub(crate) const ENV_ALG_PREFIX: &str = "alg=";

/// Envelope `mode=` optional parameter prefix.
pub(crate) const ENV_MODE_PREFIX: &str = "mode=";

/// Envelope wire mode label for raw binary payloads (`bin`).
pub(crate) const ENV_MODE_BINARY: &str = "bin";

/// Envelope wire mode label for Base64URL payloads (`b64u`).
pub(crate) const ENV_MODE_B64URL: &str = "b64u";

/// Envelope header prefix (`v1;kid=`).
pub(crate) const ENV_HEADER_PREFIX: &str = "v1;kid=";

/// Envelope header algorithm suffix (`;alg=chacha20poly1305`).
pub(crate) const ENV_HEADER_ALG_SUFFIX: &str = ";alg=chacha20poly1305";

/// Canonical root path (`/`).
pub(crate) const ROOT_PATH: &str = "/";

/// Default tenant header name used by the `pci_strict` preset (`x-tenant-id`).
pub(crate) const PRESET_TENANT_HEADER: &str = "x-tenant-id";

/// Default PCI strict ciphertext limit (`256 KiB`).
pub(crate) const PRESET_PCI_MAX_CIPHERTEXT: usize = 262_144;

/// Default PCI strict replay window in seconds (`120` seconds).
pub(crate) const PRESET_PCI_REPLAY_WINDOW_SECS: u64 = 120;

/// Default health probe exempt path included in enterprise presets.
pub(crate) const PRESET_EXEMPT_HEALTHZ: &str = "/healthz";

/// Default readiness probe exempt path included in enterprise presets.
pub(crate) const PRESET_EXEMPT_READYZ: &str = "/readyz";

/// Frozen HTTP/1.1 `400 Bad Request` status line.
pub(crate) const WIRE_400_STATUS_LINE: &str = "HTTP/1.1 400 Bad Request\r\n";

/// Frozen HTTP/1.1 `401 Unauthorized` status line.
pub(crate) const WIRE_401_STATUS_LINE: &str = "HTTP/1.1 401 Unauthorized\r\n";

/// Frozen HTTP/1.1 `413 Payload Too Large` status line.
pub(crate) const WIRE_413_STATUS_LINE: &str = "HTTP/1.1 413 Payload Too Large\r\n";

/// Frozen HTTP/1.1 `422 Unprocessable Entity` status line.
pub(crate) const WIRE_422_STATUS_LINE: &str = "HTTP/1.1 422 Unprocessable Entity\r\n";

/// Frozen HTTP/1.1 `Content-Type:` header prefix.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &str = "content-type: ";

/// Frozen HTTP/1.1 `Content-Length:` header prefix.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &str = "content-length: ";

/// Frozen HTTP/1.1 `X-Payload-Enc-Status:` header prefix.
pub(crate) const WIRE_HDR_STATUS: &str = "x-payload-enc-status: ";

/// Frozen HTTP/1.1 `Connection: keep-alive` header line.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF line delimiter.
pub(crate) const CRLF: &str = "\r\n";

/// Diagnostic label for decrypted requests.
pub(crate) const LABEL_DECRYPTED: &str = "decrypted";

/// Diagnostic label for encrypted responses.
pub(crate) const LABEL_ENCRYPTED: &str = "encrypted";

/// Diagnostic label for passed-through plaintext requests.
pub(crate) const LABEL_PLAINTEXT: &str = "plaintext";

/// Diagnostic label for bypassed requests.
pub(crate) const LABEL_BYPASS: &str = "bypass";

/// Diagnostic label for rejected requests.
pub(crate) const LABEL_REJECTED: &str = "rejected";

/// Diagnostic label for non-blocking monitor-only violations.
pub(crate) const LABEL_MONITORED: &str = "monitored";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII hyphen byte (`-`).
pub(crate) const BYTE_HYPHEN: u8 = b'-';

/// ASCII underscore byte (`_`).
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII dot byte (`.`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII semicolon delimiter byte (`;`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII forward-slash byte (`/`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII question-mark query delimiter byte (`?`).
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// ASCII zero digit byte (`0`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII padding equals byte (`=`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR constant repeating `0x20` across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACE_BROADCAST: u64 = 0x2020_2020_2020_2020;

/// SWAR constant repeating `0x7F` across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL_BROADCAST: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Error message when active key `kid` is empty.
pub(crate) const ERR_EMPTY_ACTIVE_KID: &str = "payload-encrypt active key kid must not be empty";

/// Error prefix when a key `kid` contains invalid characters or exceeds length limit.
pub(crate) const ERR_INVALID_KID_PREFIX: &str = "invalid payload-encrypt key kid: ";

/// Error prefix when a duplicate `kid` is configured in the key rotation ring.
pub(crate) const ERR_DUPLICATE_KID_PREFIX: &str = "duplicate payload-encrypt key kid: ";

/// Error prefix when an all-zero 256-bit key is supplied.
pub(crate) const ERR_ZERO_KEY_PREFIX: &str = "payload-encrypt key must not be all zeros for kid: ";

/// Error prefix when a configured HTTP header name is invalid.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid payload-encrypt header name: ";

/// Error prefix when a configured HTTP header value is invalid.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid payload-encrypt header value: ";

/// Error prefix when a configured protected or exempt route rule is invalid.
pub(crate) const ERR_INVALID_ROUTE_RULE_PREFIX: &str = "invalid payload-encrypt route rule: ";

/// Error message when `max_ciphertext_bytes` is smaller than [`AEAD_TAG_LEN`].
pub(crate) const ERR_INVALID_MAX_CIPHERTEXT: &str =
    "payload-encrypt max_ciphertext_bytes must be at least 16 bytes";

/// Error message when replay guard is enabled with zero window or shard capacity.
pub(crate) const ERR_INVALID_REPLAY_WINDOW: &str =
    "payload-encrypt replay guard requires non-zero window_secs and shard_capacity";

/// Error message when [`crate::PayloadEncryptPlugin::init`] is invoked more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "global PayloadEncryptPlugin is already initialized";
