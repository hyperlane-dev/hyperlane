/// Enforcement mode governing how [`BotGuardEngine`] responds to detected bots and anomalies.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BotGuardMode {
    /// Actively rejects high-risk or rate-exceeding bots with frozen `403`/`429` wire responses.
    #[default]
    Block,
    /// Stamps classification, score, and anomaly headers without blocking the request.
    TagHeader,
    /// Evaluates policy, stores [`BotAssessment`], and records telemetry without blocking or tagging.
    Monitor,
}

/// Primary `User-Agent` classification produced by the pre-compiled Aho-Corasick DFA.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BotCategory {
    /// No allowlist, automation, or malicious signature matched.
    #[default]
    Standard,
    /// Matched a verified search engine or social crawler allowlist signature.
    VerifiedCrawler,
    /// Matched a headless browser or HTTP scripting automation signature.
    HeadlessAutomation,
    /// Matched a known malicious scanner or abusive scraper signature.
    MaliciousBot,
}

/// Final policy decision produced by [`BotGuardEngine::evaluate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BotGuardDecision {
    /// Request satisfied risk and behavioral thresholds.
    Allowed,
    /// Request was bypassed by route or HTTP method scoping.
    Exempted,
    /// Request was classified and tagged in [`BotGuardMode::TagHeader`].
    Tagged,
    /// Request exceeded policy thresholds while operating in [`BotGuardMode::Monitor`].
    Monitored,
    /// Request was rejected with `403 Forbidden` due to malicious signature or high risk score.
    Blocked,
    /// Request was rejected with `429 Too Many Requests` due to behavioral rate anomaly.
    RateLimited,
}

/// Configuration and initialization errors returned by [`BotGuardEngine::compile`] and [`BotGuardPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BotGuardError {
    /// A configured route path or prefix did not start with `/` or contained control characters.
    InvalidPath(String),
    /// A configured header name was empty or contained invalid HTTP token bytes.
    InvalidHeaderName(String),
    /// A configured header value contained control characters or was empty.
    InvalidHeaderValue(String),
    /// Risk threshold (`> 100`) or rate window (`0` when rate limit is enabled) was invalid.
    InvalidThreshold,
    /// [`BotGuardPlugin::init`] was invoked more than once.
    AlreadyInitialized,
}
