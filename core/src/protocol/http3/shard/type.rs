/// Fatal callback invoked when cryptographic CID entropy generation fails.
pub(crate) type ShardEntropyAbort = fn() -> !;
