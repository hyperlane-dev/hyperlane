# AGENTS.md — `hyperlane-plugin-concurrency`

Concise engineering and iteration guidelines for `hyperlane-plugin-concurrency` (`plugin/concurrency/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Lock-free atomic global and per-prefix in-flight concurrency limiter with AIMD adaptive load shedding, optional `Semaphore` wait queue, RAII `Context` permits, and prebuilt `503` wire responses.
- **Dependencies**: Internal `hyperlane` (uses re-exported Tokio `Semaphore`/`timeout`); external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct}.rs` (`CONCURRENCY_PLUGIN`, limiter/permit internals, and prefix/AIMD helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `ConcurrencyRequestHook` (`#[hyperlane::request_middleware(-108)]`, sheds with prebuilt `503` + `Status::Reject`) and `ConcurrencyResponseHook` (`#[hyperlane::response_middleware(85)]`, releases permit and returns `Status::Continue`) MUST remain transparent when unconfigured.
- **Exactly-once RAII permit release**: `ConcurrencyPermitInner::release_once` MUST guard release atomically (`released.swap(true, ...)`) so explicit release and `Drop` on early `Status::Reject`/panic/disconnect never leak or double-decrement slots.
- **Atomic partial-acquire rollback**: If global acquisition succeeds while prefix acquisition fails or times out, always decrement `global_in_flight` and drop any held global semaphore permit before returning `Err`.
- **Zero-semaphore fast path & AIMD bounds**: Allocate Tokio `Semaphore` queues only when `wait_timeout_ms > 0`; clamp AIMD `effective_limit` within `[min_limit.max(1).min(max_in_flight), max_in_flight]` and `decrease_percent` within `1..=99`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/concurrency/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-concurrency --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-concurrency --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
