# AGENTS.md — `hyperlane-plugin-maintenance`

Concise engineering and iteration guidelines for `hyperlane-plugin-maintenance` (`plugin/maintenance/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Lock-free atomic live `Active`/`ReadOnly`/`Maintenance` traffic gate with path/prefix exemptions, constant-time bypass tokens, prebuilt `503` wire responses, and `MaintenanceHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct}.rs` (`MAINTENANCE_PLUGIN` and comparison/prefix helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `MaintenanceHook` (`#[hyperlane::request_middleware(-109)]`) MUST run right AFTER `HealthHook` (`-110`) so probes remain reachable during maintenance; stay transparent (`Status::Continue`) when unconfigured and flush prebuilt `503` wire bytes before returning `Status::Reject`.
- **Single-atomic `Active` fast path**: Store live `MaintenanceMode` in `AtomicU8` (`Acquire`/`Release`) so `Active` traffic incurs zero locks and zero heap allocations while allowing instant runtime mode switches.
- **Safe-method `ReadOnly` & segment-bounded exemptions**: In `ReadOnly`, allow only `GET`/`HEAD`/`OPTIONS` unless matched by exact exempt path, segment-bounded exempt prefix, or valid bypass token.
- **Constant-time bypass token verification**: Compare the trimmed bypass header value against ALL configured non-empty tokens without early exit (`#[inline(never)]` + `black_box`) to avoid secret-byte and token-position timing leaks.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/maintenance/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-maintenance --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-maintenance --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
