/// Deployment color slot targeted by [`BlueGreenEngine`](crate::BlueGreenEngine).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum DeploymentSlot {
    /// Primary Blue deployment slot.
    #[default]
    Blue,
    /// Standby/alternate Green deployment slot.
    Green,
}

/// Per-route pin policy controlling how matching paths interact with Blue/Green routing.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RouteSlotPin {
    /// Always route matching requests to the Blue slot regardless of active color or ramp weight.
    Blue,
    /// Always route matching requests to the Green slot regardless of active color or ramp weight.
    Green,
    /// Always route matching requests to the current active slot, ignoring gradual ramp traffic.
    ActiveOnly,
    /// Exempt matching requests completely from Blue/Green routing and header injection.
    Bypass,
}

/// Routing decision reason recorded in [`BlueGreenSummary`](crate::BlueGreenSummary).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum BlueGreenDecision {
    /// Routed to the currently active deployment slot.
    #[default]
    Active,
    /// Routed to the standby deployment slot via deterministic gradual ramp/drain bucketing.
    GradualRamp,
    /// Routed via an authorized `X-Deployment-Slot` request header override.
    OverrideHeader,
    /// Routed via an authorized preview cookie override.
    OverrideCookie,
    /// Routed via a compiled per-route pin rule.
    RoutePin,
    /// Bypassed due to disabled configuration, exempt route pin, or manual request bypass.
    Bypassed,
    /// Evaluated in `monitor_only` dry-run mode without mutating downstream headers.
    Monitored,
}

/// Curated enterprise configuration presets for [`BlueGreenConfig::from_preset`](crate::BlueGreenConfig::from_preset).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BlueGreenPreset {
    /// Instant atomic cutover with internal-only preview overrides and 30s cooldown.
    InstantCutover,
    /// 10% (`1_000` bps) deterministic `XxHash3_64` sticky cohort ramp to standby with `Vary` emission.
    GradualRamp10Pct,
    /// Sticky `Set-Cookie` emission with token + RFC 1918/loopback preview authorization.
    StickyCookiePreview,
    /// Strict automatic rolling-window `5xx` rollback (`5%` threshold over `60s`, min `20` samples).
    AutoRollbackStrict,
    /// Dry-run audit mode recording routing decisions and telemetry without mutating headers.
    MonitorAudit,
}

/// Validation and lifecycle control errors returned by [`BlueGreenEngine`](crate::BlueGreenEngine).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlueGreenError {
    /// Process-wide singleton was already initialized via [`BlueGreenPlugin::init`](crate::BlueGreenPlugin::init).
    AlreadyInitialized,
    /// Configured header name failed RFC 9110 HTTP token validation.
    InvalidHeaderName(String),
    /// Configured pool identifier, cookie name, or seed contained invalid or control bytes.
    InvalidConfigValue(String),
    /// Configured gradual ramp weight exceeded [`MAX_RAMP_BPS`](crate::MAX_RAMP_BPS) (`10_000`).
    InvalidRampBps(u16),
    /// Configured auto-rollback error threshold exceeded [`MAX_RAMP_BPS`](crate::MAX_RAMP_BPS) or was zero while enabled.
    InvalidAutoRollbackConfig(String),
    /// Configured trusted preview CIDR string could not be parsed.
    InvalidCidr(String),
    /// Configured per-route path or prefix was invalid.
    InvalidRoutePath(String),
    /// Cutover or rollback was rejected because the minimum cooldown interval had not elapsed.
    CooldownActive {
        /// Remaining cooldown duration in milliseconds.
        remaining_ms: u64,
    },
}
