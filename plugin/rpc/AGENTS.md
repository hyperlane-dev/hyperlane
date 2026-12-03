# AGENTS.md — `hyperlane-plugin-rpc`

Concise engineering and iteration guidelines for `hyperlane-plugin-rpc` (`plugin/rpc/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: JSON-RPC 2.0 `XxHash3_64` router (`RpcRouter`), zero-spawn concurrent batch/notification dispatch, payload/batch caps, `RpcInterceptor`, and `RpcHook`.
- **Dependencies**: Internal `hyperlane`; external `serde`, `serde_json`, `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`RPC_PLUGIN`, cached error wires, and prepared-call internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `RpcHook` (`#[hyperlane::request_middleware(-70)]`) MUST return `Status::Continue` when unconfigured or when `path != endpoint`, and flush response wire bytes before returning `Status::Reject` on the RPC endpoint.
- **Transport & DoS caps before parsing**: Enforce `POST` (`405`), `body.len() <= max_body_size` (`413`) before JSON deserialization, and `batch.len() <= max_batch_size` (`-32600`) without invoking handlers.
- **JSON-RPC 2.0 & notification conformance**: Require `jsonrpc == "2.0"` and non-empty `method`, reject duplicate object keys, suppress responses for missing/`null` `id` notifications (HTTP `204 No Content` for single or all-notification batches), and distinguish `-32700` Parse Error vs `-32600` Invalid Request (including `[]`).
- **Interceptor order & zero-spawn batching**: Invoke `RpcInterceptor::before_call` after envelope validation and BEFORE method lookup; preserve input ordering across concurrent `poll_fn` batch futures.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/rpc/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-rpc --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-rpc --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
