# AGENTS.md — `hyperlane-plugin-cors`

Concise engineering and iteration guidelines for `hyperlane-plugin-cors` (`plugin/cors/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Precompiled zero-allocation CORS policy engine (`CorsConfig`, `AllowOrigin`, `CompiledCors`), preflight `OPTIONS` short-circuiting, credentials safety guard, and `Vary` merging.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,type}.rs` (`CORS_PLUGIN`, fast preflight, host parsing, and header validation helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `CorsRequestHook` (`#[hyperlane::request_middleware(-100)]`, short-circuits preflight `OPTIONS` with `204` + `Status::Reject`) and `CorsResponseHook` (`#[hyperlane::response_middleware(-80)]`, re-applies headers if cleared and returns `Status::Continue`) MUST stay transparent when unconfigured.
- **Fetch spec credentials guard**: Never emit `Access-Control-Allow-Origin: *` when `allow_credentials == true` (reflect validated origin instead), and always emit `Vary: Origin` whenever origin varies (`!is_any_wildcard`).
- **CRLF rejection & safe non-mirroring**: Reject control bytes (`< 0x20` except `\t`, and `0x7f`) in configured headers, reflected `Origin`, and mirrored `Access-Control-Request-Headers`; invalid configured `allow_headers` MUST NOT silently fall back to mirroring arbitrary client headers.
- **Strict suffix authority boundaries**: `AllowOrigin::Suffix` matches only extracted authority host (supporting IPv6 `[...]`), ensuring `.svc.local` matches `svc.local` and `*.svc.local` while rejecting `evilsvc.local`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/cors/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-cors --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-cors --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
