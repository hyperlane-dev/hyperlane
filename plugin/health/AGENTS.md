# AGENTS.md — `hyperlane-plugin-health`

Concise engineering and iteration guidelines for `hyperlane-plugin-health` (`plugin/health/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: `/healthz`, `/livez`, and `/readyz` Kubernetes/orchestrator probes with concurrent async `HealthCheck` execution, per-probe timeouts, snapshot TTL caching, lock-free drain flag, and `HealthHook`.
- **Dependencies**: Internal `hyperlane`; external `serde`, `serde_json`, `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`HEALTH_PLUGIN` and join/wire helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `HealthHook` (`#[hyperlane::request_middleware(-110)]`) runs BEFORE `MaintenanceHook` (`-109`) and `RateLimitHook` (`-95`) so probes survive maintenance/throttling; stay transparent (`Status::Continue`) when unconfigured and send wire bytes before `Status::Reject` on matched probe paths.
- **Liveness vs. draining separation**: `/livez` MUST always return `200 OK` (reporting `"draining":true` when draining) without executing dependency checks; `/readyz` and `/healthz` immediately short-circuit to `503` while draining; `mark_draining()`/`clear_draining()` MUST invalidate the snapshot cache.
- **Concurrent panic-isolated probes**: `HealthChecksJoin` catches panics around both `check.check()` and every `poll(cx)` (`Down`, preserving probe registration order), allocates timers lazily only on `Poll::Pending`, and enforces `check_timeout_ms.max(1)`.
- **Aggregation & wire fast path**: Aggregate strictly as `Down > Degraded > Up` (only `Down` maps to `503`), always emit `Cache-Control: no-store`, restrict prebuilt HTTP/1.1 wire fast paths to `!is_head && HTTP/1.1 && empty headers`, and still set response status on `Context` for downstream metrics/logging.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/health/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-health --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-health --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
