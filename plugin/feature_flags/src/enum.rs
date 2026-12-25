/// Reason explaining why a feature flag evaluation produced its decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlagReason {
    /// Disabled immediately by the flag's emergency kill-switch override.
    KillSwitch,
    /// Forced disabled because the subject matched the `O(1)` blocklist.
    Blocklist,
    /// Forced enabled because the subject matched the `O(1)` allowlist.
    Allowlist,
    /// Matched an ordered request targeting rule.
    Rule,
    /// Decided by deterministic `XxHash3_64` basis-point rollout bucketing.
    Rollout,
    /// Fell back to the flag's default disabled state (`enabled == false`).
    Default,
    /// Requested flag name does not exist in the active snapshot.
    NotFound,
}

/// Request predicate evaluated by an ordered [`TargetingRule`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TargetingCondition {
    /// Matches when request header `name` (ASCII case-insensitive) equals `value`.
    HeaderEquals {
        /// Request header name.
        name: String,
        /// Expected exact header value.
        value: String,
    },
    /// Matches when query parameter `name` equals `value`.
    QueryEquals {
        /// Query parameter key.
        name: String,
        /// Expected exact query parameter value.
        value: String,
    },
    /// Matches when the request path begins with the segment-bounded prefix.
    PathPrefix(String),
}

/// Internal compiled targeting condition with pre-normalized header names and path prefixes.
#[derive(Clone, Debug)]
pub(crate) enum CompiledCondition {
    /// Case-normalized header lookup paired with exact expected value.
    HeaderEquals {
        /// Lowercased header key.
        name_lower: String,
        /// Expected exact header value.
        value: String,
    },
    /// Query parameter lookup paired with exact expected value.
    QueryEquals {
        /// Query parameter key.
        name: String,
        /// Expected exact query parameter value.
        value: String,
    },
    /// Normalized segment-bounded path prefix.
    PathPrefix(String),
}
