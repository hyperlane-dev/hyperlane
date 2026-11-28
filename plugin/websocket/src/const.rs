/// Pre-concatenated point-to-point key prefix including the trailing separator hyphen.
pub(crate) const POINT_TO_POINT_PREFIX: &str = "ptp--";

/// Pre-concatenated point-to-group key prefix including the trailing separator hyphen.
pub(crate) const POINT_TO_GROUP_PREFIX: &str = "ptg--";

/// Stack buffer capacity in bytes for formatting broadcast room keys without heap allocation.
pub(crate) const STACK_KEY_BUF_LEN: usize = 64;
