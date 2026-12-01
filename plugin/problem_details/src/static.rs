use super::*;

/// Global process-wide [`ProblemDetailsPlugin`] singleton.
pub(crate) static PROBLEM_DETAILS_PLUGIN: OnceLock<ProblemDetailsPlugin> = OnceLock::new();
