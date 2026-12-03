# AGENTS.md — `hyperlane-plugin-auth`

Concise engineering and iteration guidelines for `hyperlane-plugin-auth` (`plugin/auth/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Pure-Rust HS256 JWT (`kid` rotation), API key, HTTP Basic, RBAC `AuthPrincipal`, extensible `Authenticator` (`authenticate` + `authenticate_sync`), and `AuthHook`.
- **Dependencies**: Internal `hyperlane`; external `serde`, `serde_json`, `lombok-macros`. Keep crypto primitives dependency-free.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait,type}.rs` (`AUTH_PLUGIN`, `HmacSha256Key`, stack JSON/claim visitors stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `AuthHook` (`#[hyperlane::request_middleware(-90)]`) MUST return `Status::Continue` when `AUTH_PLUGIN` is unconfigured or the path is exempt; fail closed with prebuilt `401`/`403` wire bytes before returning `Status::Reject`.
- **Algorithm pinning & MAC-before-decode**: Require 3 non-empty JWT segments, pin `alg == "HS256"` (reject `none` and all others), and verify HMAC-SHA256 via `constant_time_eq` before parsing payload JSON.
- **Duplicate claim rejection**: Custom `JwtClaimsVisitor` MUST reject duplicate standard claims (`sub`/`iss`/`aud`/`exp`/`nbf`/`iat`/`jti`/`roles`, including `null` duplicates) and enforce required `sub`.
- **Constant-time verification & crypto vectors**: Scan API keys and Basic passwords using `constant_time_eq` without early exit; keep `aarch64` HW SHA-256 bit-identical to software SHA-256 and covered by RFC 4231 test vectors.
- **Sync fast path**: Built-in authenticators implement `authenticate_sync` to avoid `Box::pin` allocations; `CompositeAuthenticator` falls through only on `MissingCredentials`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/auth/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-auth --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-auth --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
