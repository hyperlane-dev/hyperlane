# AGENTS.md — `hyperlane-plugin-mcp`

Concise engineering and iteration guidelines for `hyperlane-plugin-mcp` (`plugin/mcp/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Streamable HTTP Model Context Protocol (`2025-03-26`) server with `XxHash3_64` tool/resource/prompt registries (`McpRegistry`), 16-shard bounded TTL sessions, `Origin` DNS-rebinding guard, and `McpHook`.
- **Dependencies**: Internal `hyperlane`; external `serde`, `serde_json`, `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,type}.rs` (`MCP_PLUGIN` and JSON visitor/session internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `McpHook` (`#[hyperlane::request_middleware(-60)]`) MUST return `Status::Continue` when unconfigured or when `path != endpoint`, and flush response bytes before returning `Status::Reject` on the MCP endpoint.
- **Streamable HTTP security & method guards**: Reject disallowed `Origin` headers with `403` when `allowed_origins` is non-empty (case-insensitive; absent `Origin` allowed for non-browser clients), allow only `POST`/`DELETE` (`405` otherwise), enforce `max_body_size` (`413`), and map `DELETE` to `close_session` (`204`/`404`).
- **Correlation-ID-preserving JSON-RPC parsing**: Keep single-pass `McpRpcRequestVisitor` draining non-string `name`/`uri` fields as `None` so `-32602 Invalid params` echoes the original `"id"`, and return `202 Accepted` for notifications.
- **16-shard bounded high-entropy sessions & list cache invalidation**: Enforce `max_sessions` via CAS after expired purges (returning `503`/`-32603` when saturated), return `404` on unknown/expired `Mcp-Session-Id` for non-`initialize` calls, and replace `tools_list_cache`/`resources_list_cache`/`prompts_list_cache` on every `register_*` mutation.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/mcp/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-mcp --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-mcp --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
