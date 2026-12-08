use super::*;

/// Global process-wide [`SessionPlugin`] singleton initialized via [`SessionPlugin::init`].
pub(crate) static SESSION_PLUGIN: OnceLock<SessionPlugin> = OnceLock::new();

/// Lock-free monotonic counter feeding high-entropy session ID generation.
pub(crate) static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Process-unique seed initialized once on first session ID generation.
pub(crate) static SESSION_SEED: OnceLock<u64> = OnceLock::new();

/// Shared immutable empty session attribute map reused across anonymous and destroyed sessions.
pub(crate) static EMPTY_SESSION_VALUES: OnceLock<Arc<HashMap<String, String>>> = OnceLock::new();

thread_local! {
    /// Per-thread cache of the most recently used short HMAC-SHA256 signing secret (`<= 64` bytes).
    pub(crate) static SESSION_HMAC_KEY_CACHE: RefCell<CachedHmacKey> = const {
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
