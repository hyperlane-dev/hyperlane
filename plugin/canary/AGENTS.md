# AGENTS.md — `hyperlane-plugin-canary`

Concise engineering and iteration guidelines for `hyperlane-plugin-canary` (`plugin/canary/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Feature flags, A/B experiments, and deterministic `XxHash3_64` basis-point sticky rollouts (`CanaryPlugin`, `CanaryDecision`, `CanaryRequestHook`, `CanaryResponseHook`).
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct}.rs` (`CANARY_PLUGIN`, `CompiledExperiment`, and cookie/prefix/vary helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `CanaryRequestHook` (`#[hyperlane::request_middleware(-88)]`) and `CanaryResponseHook` (`#[hyperlane::response_middleware(-68)]`) MUST stay transparent (`Status::Continue`) when `CANARY_PLUGIN` is unconfigured; response order `-68` MUST precede `CacheResponseHook` (`-65`) so `Vary` is set before caching.
- **Deterministic bucketing stability**: `bucket_basis_points` hashes `experiment || 0xFF || subject` via `XxHash3_64` modulo `10_000`; never alter the separator or hash algorithm without a coordinated breaking release.
- **Identity & prefix precedence**: Longest segment-bounded prefix wins; resolve identity strictly as `override_header` > `sticky_header` > `sticky_cookie` (zero-alloc scan) > request `path`.
- **Weight clamping & `Vary` hygiene**: Drop `weight_bps == 0` arms, saturate cumulative weights at `10_000` (falling through to `default_variant`), and merge `sticky_header` into `Vary` without duplicating tokens or overriding `*`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/canary/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-canary --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-canary --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
