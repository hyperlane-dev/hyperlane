# AGENTS.md — `hyperlane-plugin-scheduler`

Concise engineering and iteration guidelines for `hyperlane-plugin-scheduler` (`plugin/scheduler/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Background async interval and 5-field UTC cron job scheduler (`Scheduler`, `SchedulerHandle`, `CronMask`, `JobHandler`, `JobMetrics`) with overlap protection and panic isolation.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,struct,trait}.rs` (no `static.rs`; internal runner helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Standalone background model**: Register NO `ServerHook` middleware or process-wide `OnceLock` singleton; tasks start explicitly via `Scheduler::start() -> SchedulerHandle` and drain cleanly on `SchedulerHandle::shutdown().await`.
- **Task panic isolation**: Execute every tick inside an inner `tokio::spawn` and await its `JoinHandle` so panicking jobs increment `metrics.panics` without killing the scheduler loop.
- **Lock-free overlap guard**: When `skip_if_running` is true, acquire `in_flight` via `compare_exchange(false, true, AcqRel, Acquire)` (incrementing `metrics.skipped` on contention) and unconditionally store `false` (`Release`) after completion, error, or panic.
- **UTC 5-field cron & interval validation**: Reject `Duration::ZERO` (`SchedulerError::ZeroInterval`), step `0`, out-of-range fields, and `start > end`; map weekday `7 -> 0` (Sunday); keep O(1) bitmask + Hinnant UTC matching and strictly future `:00`-aligned `next_unix_secs_after` search bounded to 1 leap year.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/scheduler/README.md` (and `plugin/README.md` / root `README.md` if public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-scheduler --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-scheduler --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
