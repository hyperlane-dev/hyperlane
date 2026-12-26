use super::*;

/// Global process-wide [`RedirectEngine`] installed by [`RedirectPlugin::init`].
pub(crate) static GLOBAL_REDIRECT: OnceLock<RedirectEngine> = OnceLock::new();

/// Lock-free round-robin counter assigning cache-line-isolated telemetry stripes.
pub(crate) static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);
