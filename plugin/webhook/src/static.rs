use super::*;

/// Global process-wide [`WebhookPlugin`] singleton initialized via [`WebhookPlugin::init`].
pub(crate) static WEBHOOK_PLUGIN: OnceLock<WebhookPlugin> = OnceLock::new();

/// Process-wide monotonic wall-clock anchor eliminating per-verification `SystemTime::now()` syscalls.
pub(crate) static WEBHOOK_CLOCK_ANCHOR: OnceLock<WebhookClockAnchor> = OnceLock::new();

/// Static zero-allocation reject marker for `401 Unauthorized` webhook rejections.
pub(crate) static WEBHOOK_REJECT_UNAUTH: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Static zero-allocation reject marker for `409 Conflict` replayed webhook rejections.
pub(crate) static WEBHOOK_REJECT_REPLAY: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Static zero-allocation reject marker for `413 Payload Too Large` webhook rejections.
pub(crate) static WEBHOOK_REJECT_TOO_LARGE: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Per-thread cache of the most recently used short HMAC-SHA256 key (`<= 64` bytes).
    pub(crate) static THREAD_HMAC_KEY_CACHE: RefCell<CachedHmacKey> = const {
        RefCell::new(CachedHmacKey {
            key_bytes: [0u8; 64],
            key_len: u8::MAX,
            pre: HmacSha256Key {
                ipad_state: [0u32; 8],
                opad_state: [0u32; 8],
            },
        })
    };
}
