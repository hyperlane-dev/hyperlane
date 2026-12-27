use super::*;

/// Global compiled [`RobotsEngine`] installed once via [`RobotsPlugin::init`].
pub(crate) static GLOBAL_ROBOTS: OnceLock<RobotsEngine> = OnceLock::new();

/// Global round-robin counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Pre-allocated `Context` attribute slot for [`RobotsDecision::Allowed`].
pub(crate) static DECISION_SLOT_ALLOWED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated `Context` attribute slot for [`RobotsDecision::Skipped`].
pub(crate) static DECISION_SLOT_SKIPPED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated `Context` attribute slot for [`RobotsDecision::Blocked`].
pub(crate) static DECISION_SLOT_BLOCKED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated `Context` attribute slot for [`RobotsDecision::Monitored`].
pub(crate) static DECISION_SLOT_MONITORED: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated `Context` attribute slot for [`RobotsDecision::ServedRobotsTxt`].
pub(crate) static DECISION_SLOT_SERVED_TXT: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Pre-allocated `Context` attribute slot for [`RobotsDecision::ServedNotModified`].
pub(crate) static DECISION_SLOT_SERVED_304: OnceLock<ArcAnySendSync> = OnceLock::new();

thread_local! {
    /// Worker-local stripe index into [`RobotsEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;
}
