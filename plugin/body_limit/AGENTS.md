# AGENTS.md — `hyperlane-plugin-body-limit`

Concise engineering and iteration guidelines for `hyperlane-plugin-body-limit` (`plugin/body_limit/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Global, segment-bounded per-prefix, and per-MIME request payload size guard with prebuilt `413 Payload Too Large` wire rejection.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct}.rs` (`BODY_LIMIT_PLUGIN` and parsing helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `BodyLimitHook` (`#[hyperlane::request_middleware(-106)]`) runs BEFORE `CompressionRequestHook` (`-104`) so wire limits apply before decompression; return `Status::Continue` when unconfigured and flush prebuilt `413` bytes before returning `Status::Reject`.
- **Strict precedence**: Sort both `prefix_rules` and `mime_rules` descending by length; resolve strictly as longest segment-bounded path prefix > longest ASCII case-insensitive base MIME prefix (stripped at `;`) > `default_max_bytes`.
- **Unlimited sentinel**: `effective_limit == 0` MUST yield `Allow { limit_bytes: 0 }` to support per-route opt-out.
- **Dual size validation**: Check both buffered body length and parsed `Content-Length` (when `check_content_length` is enabled) to block spoofed oversized headers on zero-alloc hot paths.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/body_limit/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-body-limit --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-body-limit --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
