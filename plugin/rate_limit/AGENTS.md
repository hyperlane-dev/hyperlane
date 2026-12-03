# AGENTS.md — `hyperlane-plugin-rate-limit`

Concise engineering and iteration guidelines for `hyperlane-plugin-rate-limit` (`plugin/rate_limit/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: 64-way sharded lock-free atomic GCRA and fixed-window rate limiter (`ShardedRateLimiter`), bounded key store, pluggable `KeyExtractor`/`RateLimitStore`, RFC `RateLimit-*` headers, and `RateLimitHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`RATE_LIMIT_PLUGIN`, `FastDiv64`, and shard bucket internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `RateLimitHook` (`#[hyperlane::request_middleware(-95)]`) MUST stay transparent (`Status::Continue`) when unconfigured; attach RFC `ratelimit-{limit,remaining,reset}` headers when `include_headers` is true and send `429` + `Retry-After` (`>= 1`s) before `Status::Reject` on denial.
- **64-shard read-lock atomic hot path**: Keep existing keys on shard read-locks with lock-free CAS mutations (GCRA TAT in ns; packed `(window_id, count)` FixedWindow CAS with 2-word overflow fallback) and Granlund-Montgomery `FastDiv64`.
- **Active-debt eviction protection**: `is_entry_live` MUST retain entries with live quota debt (`primary > now_ns` for GCRA; `entry_win == current_win` for FixedWindow) plus `last_seen_step_ns` slack so `purge_expired()` and eviction never enable eviction-based rate-limit bypass.
- **Fail-closed `max_keys` & anti-spoofing default**: Fail closed (`429`) if `key_count >= max_keys` persists after expiry purges; default `RateLimitPlugin::init` uses `ClientIpKeyExtractor::new(false)` (never trusting spoofable `X-Forwarded-For` unless explicitly enabled) with a direct unboxed `fast_store` path.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/rate_limit/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-rate-limit --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-rate-limit --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
