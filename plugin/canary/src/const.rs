/// Context attribute key storing the resolved [`CanaryDecision`].
pub const ATTR_CANARY_DECISION: &str = "hyperlane_plugin_canary.decision";

/// Basis-point denominator (`10_000` = 100.00%).
pub const BASIS_POINTS_MAX: u16 = 10_000;

/// Default sticky bucketing header (`x-user-id`).
pub const DEFAULT_STICKY_HEADER: &str = "x-user-id";

/// Default forced override header (`x-canary-override`).
pub const DEFAULT_OVERRIDE_HEADER: &str = "x-canary-override";

/// Default response header advertising selected experiment variant (`x-variant`).
pub const DEFAULT_VARIANT_HEADER: &str = "x-variant";

/// Root slash constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Preformatted internal map key for zero-allocation lookup/update of [`CanaryDecision`].
pub(crate) const ATTR_CANARY_DECISION_MAP_KEY: &str =
    "External(\"hyperlane_plugin_canary.decision\")";

/// Stack copy buffer capacity for emitting `X-Variant` response header without heap allocation.
pub(crate) const VARIANT_STACK_CAP: usize = 64;

/// ASCII forward-slash byte (`/`).
pub(crate) const ASCII_SLASH: u8 = b'/';

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Domain separator byte written between experiment name and sticky subject when bucketing.
pub(crate) const BUCKET_HASH_SEP: u8 = 0xffu8;
