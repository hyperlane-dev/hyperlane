# AGENTS.md — `hyperlane-plugin-rewrite`

Concise engineering and iteration guidelines for `hyperlane-plugin-rewrite` (`plugin/rewrite/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Zero-allocation URL normalization, canonical HTTPS/host redirects, `O(1)` exact table rewrites, segment-bounded prefix rules, and compiled regex rewrites (`RewritePlugin`, `RewriteHook`).
- **Dependencies**: Internal `hyperlane`; external `regex`, `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,type}.rs` (`REWRITE_PLUGIN` and fast-regex/SWAR helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `RewriteHook` (`#[hyperlane::request_middleware(-102)]`) MUST return `Status::Continue` when unconfigured or after mutating `Request::path`, and flush wire bytes before returning `Status::Reject` on redirects.
- **Strict evaluation order & single-hop redirects**: Evaluate strictly as (1) canonical HTTPS/host redirect (combining scheme + host in 1 hop; honoring `X-Forwarded-Proto`/`Forwarded` only when `trust_forwarded_proto` is true), (2) slash normalization, (3) exact map, (4) longest segment-bounded prefix, (5) regex rules in order.
- **CRLF/NUL header safety**: Reject `\r`, `\n`, `\0` at compile time (`RewriteError::UnsafeLocation`) and re-validate dynamic redirect locations against RFC 9110 bytes before stack wire emission.
- **Attribute, query & fast-regex parity**: Preserve original path under `ATTR_ORIGINAL_PATH` on internal rewrites, preserve query strings on redirects unless target contains `?` or `preserve_query == false`, and keep `try_compile_fast_regex` strictly equivalent to full `Regex`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/rewrite/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-rewrite --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-rewrite --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
