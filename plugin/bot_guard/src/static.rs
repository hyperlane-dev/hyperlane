use super::*;

/// Global compiled bot-guard engine installed once via [`BotGuardPlugin::init`].
pub(crate) static BOT_GUARD_ENGINE: OnceLock<BotGuardEngine> = OnceLock::new();

/// Process-wide monotonic clock anchor avoiding `SystemTime::now()` on every request.
pub(crate) static CLOCK_ANCHOR: OnceLock<Instant> = OnceLock::new();

/// Global counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local stripe index into [`BotGuardEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) % TELEMETRY_STRIPE_COUNT;
}
