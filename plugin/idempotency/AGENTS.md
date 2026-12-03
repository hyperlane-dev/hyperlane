# AGENTS.md — `hyperlane-plugin-idempotency`

Concise engineering and iteration guidelines for `hyperlane-plugin-idempotency` (`plugin/idempotency/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: HTTP `Idempotency-Key` middleware with 64-bit request payload fingerprinting, 64-shard bounded `InMemoryIdempotencyStore` + pluggable async `IdempotencyStore`, in-flight conflict guarding, and zero-copy replay.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`IDEMPOTENCY_PLUGIN` and internal wire/shard helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `IdempotencyRequestHook` (`#[hyperlane::request_middleware(-78)]`, sends `400`/`409`/`422`/replayed bytes before `Status::Reject`) and `IdempotencyResponseHook` (`#[hyperlane::response_middleware(-60)]`, after `ProblemDetailsHook` `-62`, always `Status::Continue`) MUST remain transparent when unconfigured.
- **Scoped key & strict validation**: Namespace keys as `"{METHOD}|{path}|{trimmed_key}"`, validate non-empty printable ASCII (`0x20..0x7F`, `<= max_key_len`), and reject missing/invalid keys on segment-bounded `require_key_prefixes` with prebuilt `400`.
- **Fingerprint & conflict semantics**: Same key + mismatched fingerprint MUST return `422` (even while `InFlight`), same key + matching fingerprint while `InFlight` MUST return `409` + `Retry-After: 1`, and completed matches emit `idempotent-replayed: true`.
- **Leak-proof RAII `InFlight` cleanup**: `IdempotencyInFlightGuard::drop` releases unsettled slots via `store.release_on_drop` on early exit/panic; `release_sync` MUST only remove `InFlight` entries and never evict `Completed` entries.
- **Safe caching & wire fallback**: Do not cache `5xx` unless `cache_server_errors == true`, release slots when body exceeds `max_body_bytes` or `max_bytes`, and fall back from prebuilt wire to `Response::build()` on unsafe headers, `Content-Encoding`/`Transfer-Encoding`, or `text/event-stream`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/idempotency/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-idempotency --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-idempotency --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
