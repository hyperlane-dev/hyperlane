# AGENTS.md — `hyperlane-plugin-etag`

Concise engineering and iteration guidelines for `hyperlane-plugin-etag` (`plugin/etag/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Automatic strong/weak `XxHash3_64` ETag generation, zero-allocation `If-None-Match` (`304 Not Modified`), and optimistic-concurrency `If-Match` (`412 Precondition Failed`) via `EtagValidator`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait}.rs` (`ETAG_PLUGIN` and stack ETag/prefix helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `EtagRequestHook` (`#[hyperlane::request_middleware(-72)]`, flushes prebuilt `412` before `Status::Reject`) and `EtagResponseHook` (`#[hyperlane::response_middleware(-58)]`, always `Status::Continue`) MUST stay transparent when unconfigured; `-58` MUST run after `CacheResponseHook` (`-65`) and before `CompressionResponseHook` (`-55`).
- **RFC 9110 §13.1.1 strong `If-Match` comparison**: `matches_if_match_strong` MUST reject weak tags (`W/...`) on either side; `"*"` succeeds iff a current entity ETag exists; evaluate only on mutating methods (`!GET && !HEAD && !OPTIONS`) when `enforce_if_match` and `validator` are active.
- **Handler ETag preservation & `304` body clearing**: Apply only to `GET`/`HEAD` `2xx` non-bodyless responses, keep handler-supplied `ETag` intact, format generated ETags in fixed stack buffers (`[u8; 18]`/`[u8; 20]`), and clear the response body on `304 Not Modified`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/etag/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-etag --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-etag --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
