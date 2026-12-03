# AGENTS.md — `hyperlane-plugin-websocket`

Concise engineering and iteration guidelines for `hyperlane-plugin-websocket` (`plugin/websocket/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Room-based WebSocket broadcast engine (`WebSocket`, `WebSocketPlugin`, `WebSocketConfig`, `BroadcastType`) with sparse 64-shard scaling, lag recovery, and per-connection `ServerHook` lifecycle callbacks.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`, `tokio-broadcast`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`WEBSOCKET_PLUGIN`, coalesce pool, and sparse hub internals stay `pub(crate)`); tests in `tests/{broadcast_type,websocket,websocket_map}/`.

## Core Iteration Invariants

- **Route-helper lifecycle model**: Register NO global request/response `ServerHook` middleware; route handlers drive connections via `WebSocket::run(WebSocketConfig)` with `connected_hook`, `request_hook`, `sended_hook`, and `closed_hook`.
- **Symmetric room keys & `Unknown` safety**: Keep `PointToPoint(a, b)` canonically sorted (`"ptp--<min>-<max>"`), `PointToGroup(g)` as `"ptg--<g>"`, and ensure `Unknown` closes `stream` cleanly without panicking; keep keys `<= 64B` stack-formatted.
- **Zero-idle-ring sparse hub + legacy coexistence**: Keep the 64-shard `SparseWsHub` at 0 heap bytes per idle/drained `WsRoomRing`, auto-evict empty rooms on subscription drop, isolate legacy `BroadcastMap` receivers in `#[cold] Box::pin(run_legacy_connection)`, and preserve `Clone` snapshot semantics.
- **Frame-once RFC 6455 & UTF-8 boundary parity**: Pre-frame broadcasts once into shared `Arc<[u8]>` matching `WebSocketFrame::create_frame_list` byte-for-byte (text `0x01` for valid UTF-8, binary `0x02` otherwise, never splitting multi-byte UTF-8 sequences across continuation frames).
- **Exactly-once `closed_hook` & cleanup**: Always invoke `closed_hook` once (`closed_called` guard) with cleared `response.body`, broadcast any farewell payload it writes, drop subscriptions, unsubscribe empty legacy channels, and mark `stream.set_closed(true)`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/websocket/README.md` (and `plugin/README.md` / root `README.md` if public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-websocket --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-websocket --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
