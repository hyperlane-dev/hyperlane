use super::*;

#[derive(Debug)]
pub(super) struct TestWsTransport(pub(super) DuplexStream);

pub(super) struct TestWsContinueHook;

pub(super) struct TestWsEchoHook;

pub(super) struct TestWsRejectHook;

pub(super) struct TestWsGoodbyeHook;

pub(super) struct TestWsBreakLegacySendHook;

pub(super) struct TestWsBreakSparseSendHook;
