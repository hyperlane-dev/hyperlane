# AGENTS.md — `hyperlane-plugin-circuit-breaker`

Concise engineering and iteration guidelines for `hyperlane-plugin-circuit-breaker` (`plugin/circuit_breaker/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Route/prefix-scoped lock-free atomic sliding-window HTTP circuit breaker (`Closed`/`Open`/`HalfOpen` CAS probe gating, custom status predicate, prebuilt `503` wire responses).
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,type}.rs` (`CIRCUIT_BREAKER_PLUGIN`, `CompiledBreaker`, `WindowBucket`, `FastDiv64`, probe inner stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `CircuitBreakerRequestHook` (`#[hyperlane::request_middleware(-92)]`, flushes prebuilt `503` + `Retry-After` before `Status::Reject` when open) and `CircuitBreakerResponseHook` (`#[hyperlane::response_middleware(88)]`, always `Status::Continue`) MUST remain transparent when unconfigured.
- **Zero-alloc lock-free `Closed` path**: Keep `try_admit` stack-only (`BreakerPermit::Closed { slot_idx }`) with zero clock reads or heap allocations; scan sliding-window buckets only on failures.
- **Leak-proof RAII `HalfOpen` probe guard**: `HalfOpenProbeGuard` MUST release `half_open_in_flight` exactly once via atomic completion flag even when a handler panics, disconnects, or returns early `Status::Reject`.
- **CAS state transitions & recovery reset**: Transition `Open -> HalfOpen` on cooldown expiry, `HalfOpen -> Open` on any failed probe, and `HalfOpen -> Closed` with `reset_window()` once `half_open_success_threshold` is met so stale failures cannot immediately re-trip.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/circuit_breaker/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-circuit-breaker --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-circuit-breaker --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
