# AGENTS.md — `hyperlane-plugin-mq`

Concise engineering and iteration guidelines for `hyperlane-plugin-mq` (`plugin/mq/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Pluggable async `MessageBroker` trait and 64-shard `InMemoryBroker` with consumer groups, visibility timeouts, retries, TTL expiration, and dead-letter queues (`.dlq`).
- **Dependencies**: External `lombok-macros` only (`tokio` in `[dev-dependencies]`). Keep this crate decoupled from `hyperlane` HTTP core.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`MQ_PLUGIN` and sharding/topic broker internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Broker service model**: Register NO `ServerHook` HTTP middleware; expose process-wide `MqPlugin::{init, init_with_broker, get}` alongside standalone `InMemoryBroker::new`.
- **Packed `receipt_id` & lock-free topic routing**: Keep `receipt_id` packing `topic_id` (upper 24 bits) + monotonic `seq` (lower 40 bits) so `ack`/`nack` locate `TopicBroker` in O(1) without a global receipt table.
- **All-or-nothing fan-out backpressure**: Verify `queue.len() < max_len` across ALL subscribed consumer groups before enqueuing to any group (`MqError::QueueFull` must never leave partial fan-out) and share one `Arc<MqMessage>` across `>= 2` groups.
- **Visibility deadline compaction & TTL vs. DLQ semantics**: Compact settled monotonic deadlines whenever `deadlines.len() > total_in_flight * 2 + 64` so pinned deliveries cannot leak memory; drop TTL-expired messages silently (never dead-letter), requeue lease timeouts to the front, explicit `nack(_, true)` to the back, and route exhausted retries or `nack(_, false)` to DLQ.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/mq/README.md` (and `plugin/README.md` / root `README.md` if public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-mq --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-mq --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
