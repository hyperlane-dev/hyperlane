# AGENTS.md — `hyperlane-plugin-cache`

Concise engineering and iteration guidelines for `hyperlane-plugin-cache` (`plugin/cache/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: 64-way cache-line-aligned bounded memory cache (`ShardedMemoryCache`), single-flight stampede coalescing, pluggable `CacheStore`, and HTTP response caching hooks.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct,trait,type}.rs` (`CACHE_PLUGIN`, shard/entry/wire internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `CacheRequestHook` (`#[hyperlane::request_middleware(-80)]`, returns `Status::Reject` after sending HIT bytes) and `CacheResponseHook` (`#[hyperlane::response_middleware(-65)]`, always `Status::Continue`) MUST stay transparent when `CACHE_PLUGIN` is unconfigured.
- **Exact sharded accounting**: Keep `CACHE_SHARD_COUNT = 64` aligned shards with exact `entry_count`, `total_bytes`, and `min_expires_at_ms` atomic updates across insert/update/remove/evict/purge.
- **RFC cacheability & auth safety**: Cache only `GET`/`HEAD` `200 OK` within `max_entry_bytes` with `Vary != "*"` and cacheable `Cache-Control`; bypass `Authorization`/`Cookie` (when `bypass_authenticated`) and `no-store`/`no-cache`/`private`/`max-age=0`; strip `X-Cache` and `Age` prior to storage.
- **HTTP/1.1 wire-cache & `HEAD` safety**: Never emit lazy prebuilt wire for bodyless statuses (`1xx`/`204`/`205`/`304`) or `Content-Encoding`/`Transfer-Encoding` responses; always emit an empty body on `HEAD` hits.
- **Single-flight wakeup safety**: In `get_or_load`, register `slot.notify.notified()` before checking `slot.result`, and write `slot.result` before removing the inflight slot and calling `notify_waiters()`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/cache/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-cache --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-cache --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
