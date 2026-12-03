# AGENTS.md — `hyperlane-plugin-sse`

Concise engineering and iteration guidelines for `hyperlane-plugin-sse` (`plugin/sse/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: WHATWG Server-Sent Events framing (`SseEvent`, `SseStream`), CRLF sanitization, 64-shard sparse topic pub/sub (`SseHub`), `Last-Event-ID` replay, and shared staggered heartbeats.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,type}.rs` (`SSE_PLUGIN`, coalesce buffer pool, and ring/wheel internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Route-helper model**: Register NO global request/response `ServerHook` middleware; handlers subscribe via `SseHub::subscribe` and drive streams with `SseStream::serve_subscription`.
- **WHATWG CRLF-safe framing**: Strip `\r`, `\n`, `\0` from `comment`/`id`/`event` fields, split `data` on `\r\n`/`\n`/`\r` into separate `data:` lines terminated by `\n\n`, and emit `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache`, and `x-accel-buffering: no`.
- **Sparse zero-idle-ring scaling**: Keep 64 cache-line-aligned shards enforcing atomic `max_topics`, zero heap bytes on drained/idle `SseTopicRing`, lazy wire caching in `SharedSseEvent`, and ephemeral topic eviction on `SseSubscription::drop`.
- **Wakeup, replay & heartbeat invariants**: Enable `Notified` before re-polling `try_pop` (zero lost wakeups), keep monotonic `Last-Event-ID` binary-search replay bounded to `replay_capacity`, coalesce bursts via cancellation-safe pooled buffers, use shared phase-staggered `SseHeartbeatWheel` timers, tolerate `Lagged`, and mark `stream.set_closed(true)` on channel close.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/sse/README.md` (and `plugin/README.md` / root `README.md` if public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-sse --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-sse --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
