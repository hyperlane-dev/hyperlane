# AGENTS.md — `hyperlane-plugin-negotiate`

Concise engineering and iteration guidelines for `hyperlane-plugin-negotiate` (`plugin/negotiate/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Explicit response middlewares for `Accept-Encoding` compression negotiation (`CompressMiddleware`) and conditional `304 Not Modified` ETag validation (`ConditionalMiddleware`, `EntityTag`).
- **Dependencies**: Internal `hyperlane`, `http-compress`; zero external dependencies.
- **Layout**: `src/{lib,const,fn,impl,static,struct}.rs` (`pub use struct`; `const`/`fn`/`static` stay `pub(crate)`); tests in `tests/negotiate/`.

## Core Iteration Invariants

- **Explicit manual registration only**: Do NOT attach `#[hyperlane::response_middleware]` auto-registration; callers opt in explicitly via `server.response_middleware::<CompressMiddleware>()` and `ConditionalMiddleware`.
- **No double-compression & RFC 9110 guards**: `CompressMiddleware` only marks `Content-Encoding` (never writes to stream); always skip bodyless statuses (`1xx`/`204`/`205`/`304`), bodies `< min_length`, existing `Content-Encoding`, `Cache-Control: no-transform`, and `text/event-stream`; extend `Vary` via `add_header` without duplicating `Accept-Encoding` or clobbering `*`.
- **Safe conditional `304` handling**: `ConditionalMiddleware` MUST act ONLY on `GET`/`HEAD` and `200..300` non-bodyless responses (never converting `4xx`/`5xx` to `304` on `If-None-Match: *`), preserve app-supplied `ETag`, clear body on `304`, and keep metadata headers intact.
- **Bit-exact XXH3 & RFC 9110 ETag/OWS parity**: Keep `xxhash3_64_oneshot` (including `aarch64` NEON path) bit-identical to streaming `http_compress::XxHash3_64`, validate strong ETags strictly, and trim only HTTP OWS (`SP`/`HTAB`) in fast `If-None-Match` matching.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/negotiate/README.md` (and `plugin/README.md` / root `README.md` if public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-negotiate --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-negotiate --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
