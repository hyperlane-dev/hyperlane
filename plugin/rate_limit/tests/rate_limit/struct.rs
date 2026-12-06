use super::*;

#[derive(Debug)]
pub(super) struct NoPeerTransport;

pub(super) struct StaticDecisionStore {
    pub(super) decision: RateLimitDecision,
}

pub(super) struct ConstantKeyExtractor;
