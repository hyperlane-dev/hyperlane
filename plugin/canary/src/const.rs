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
