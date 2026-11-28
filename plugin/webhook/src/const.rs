/// Context attribute key storing the verified [`WebhookEvent`] metadata.
pub const ATTR_WEBHOOK_EVENT: &str = "hyperlane_plugin_webhook_event";

/// Default Stripe webhook signature header name.
pub const HEADER_STRIPE_SIGNATURE: &str = "stripe-signature";

/// Default GitHub SHA-256 webhook signature header name.
pub const HEADER_GITHUB_SIGNATURE_256: &str = "x-hub-signature-256";

/// Default GitHub delivery nonce header name.
pub const HEADER_GITHUB_DELIVERY: &str = "x-github-delivery";

/// Default Shopify HMAC-SHA256 webhook signature header name.
pub const HEADER_SHOPIFY_HMAC_SHA256: &str = "x-shopify-hmac-sha256";

/// Default timestamp skew tolerance window in seconds (5 minutes).
pub const DEFAULT_TOLERANCE_SECS: u64 = 300;

/// Default replay-nonce TTL in seconds (10 minutes).
pub const DEFAULT_REPLAY_TTL_SECS: u64 = 600;

/// Default maximum replay cache entries across all 64 shards.
pub const DEFAULT_REPLAY_MAX_ENTRIES: usize = 65_536;

/// Default maximum inbound webhook body length in bytes (2 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Default Stripe signature scheme version key (`"v1"`).
pub const DEFAULT_STRIPE_VERSION: &str = "v1";

/// Default GitHub signature prefix (`"sha256="`).
pub const GITHUB_SHA256_PREFIX: &str = "sha256=";

/// Number of lock-striped shards in [`ReplayNonceCache`] (power of two).
pub(crate) const REPLAY_SHARD_COUNT: usize = 64;

/// FIPS 180-4 SHA-256 initial hash state words.
pub(crate) const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants.
pub(crate) const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Lowercase hexadecimal encoding table.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Standard RFC 4648 base64 encoding alphabet.
pub(crate) const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Default `Content-Type` header emitted on webhook rejection responses.
pub(crate) const REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Prebuilt response body emitted on `401 Unauthorized` signature or timestamp verification failure.
pub(crate) const BODY_UNAUTHORIZED: &[u8] = b"Invalid webhook signature";

/// Prebuilt response body emitted on `409 Conflict` when a replayed webhook delivery is detected.
pub(crate) const BODY_REPLAY: &[u8] = b"Duplicate webhook delivery";

/// Prebuilt response body emitted on `413 Payload Too Large` when body exceeds configured cap.
pub(crate) const BODY_TOO_LARGE: &[u8] = b"Webhook payload too large";

/// Debug redaction placeholder for secret bytes in [`WebhookSecret`] and [`HmacSha256Key`].
pub(crate) const DEBUG_REDACTED: &str = "<redacted>";

/// Debug struct name for [`WebhookSecret`].
pub(crate) const DEBUG_WEBHOOK_SECRET: &str = "WebhookSecret";

/// Debug struct name for [`HmacSha256Key`].
pub(crate) const DEBUG_HMAC_KEY: &str = "HmacSha256Key";

/// Domain separator byte between route prefix and nonce in replay cache digests.
pub(crate) const REPLAY_SEPARATOR: &[u8] = &[0xFF];

/// Default timestamp separator used in Stripe-style signed payloads (`"<t>.<body>"`).
pub(crate) const STRIPE_TIMESTAMP_SEP: &[u8] = b".";

/// Stripe timestamp parameter key prefix (`"t="`).
pub(crate) const STRIPE_TIME_KEY: &str = "t";
