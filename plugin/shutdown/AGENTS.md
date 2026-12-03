# AGENTS.md — `hyperlane-plugin-shutdown`

Concise engineering and iteration guidelines for `hyperlane-plugin-shutdown` (`plugin/shutdown/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Graceful shutdown coordinator (`ShutdownCoordinator`, `ShutdownGuard`, `ShutdownCallback`, `ShutdownReport`) integrating `SIGINT`/`SIGTERM` arming with Hyperlane's `ServerControlHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct,trait,type}.rs` (`SHUTDOWN_PLUGIN` and sharding helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Control-hook lifecycle model**: Register NO request/response `ServerHook` middleware; wire shutdown via `arm_signals(control)` / `execute_shutdown(Some(control))` and explicit RAII `enter() -> Option<ShutdownGuard>`.
- **32-way packed atomic shards & race-free drain**: Keep 32 `#[repr(align(128))]` shards packing `SHUTDOWN_BIT` + in-flight count; `enter()` MUST roll back and wake `drained_notify` after `fence(SeqCst)` if `SHUTDOWN_BIT` is already set, `trigger()` MUST set `SHUTDOWN_BIT` on all shards before `shards_armed = true`, and drain MUST call `notified.enable()` + `fence(SeqCst)` before checking `in_flight() == 0`.
- **LIFO callbacks before server stop**: Drain up to `drain_timeout_ms`, run `ShutdownCallback`s in strict LIFO order with per-callback `callback_timeout_ms.max(1)` bounds, and invoke `control.shutdown().await` last.
- **Cross-platform signal parity**: Keep `SIGTERM` guarded for Unix targets while preserving `ctrl_c()` (`SIGINT`) and manual `trigger()` across all platforms.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/shutdown/README.md` (and `plugin/README.md` / root `README.md` if public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-shutdown --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-shutdown --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
