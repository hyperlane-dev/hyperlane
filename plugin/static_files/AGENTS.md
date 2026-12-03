# AGENTS.md — `hyperlane-plugin-static-files`

Concise engineering and iteration guidelines for `hyperlane-plugin-static-files` (`plugin/static_files/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Traversal-proof static file server with MIME lookup (`FileExtension`), 64-shard hot-file cache, `.br`/`.gz` precompressed sidecars, `ETag`/`304`, RFC 9110 `Range` (`206`/`416`), SPA fallback, and `StaticFilesHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct,type}.rs` (`STATIC_FILES_PLUGIN` and cache/range internals stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `StaticFilesHook` (`#[hyperlane::request_middleware(-55)]`) MUST return `Status::Continue` when unconfigured, on non-`GET`/`HEAD`, outside mount prefix, or when an asset is missing/unsafe, and send bytes before `Status::Reject` when served.
- **Dual-layer traversal & symlink defense**: Reject NUL/`%00`, backslashes, `..`, malformed `%` escapes, non-UTF-8 paths, and dotfiles (unless `allow_dotfiles == true`) lexically, AND verify `canonicalize(...).starts_with(&canonical_root)` for BOTH target files and `.br`/`.gz` sidecars before reading.
- **Sidecar negotiation & `Vary`**: Select `br` > `gzip` > `raw` per `Accept-Encoding` (honoring `q=0`), preserve the uncompressed asset MIME `Content-Type`, and always emit `Content-Encoding` + `Vary: Accept-Encoding` for sidecars.
- **ETag/`304` precedence & `Range` handling**: Check strong `ETag` (`If-None-Match` -> `304`, empty body) BEFORE `Range`; serve single byte ranges with `206` (`Content-Range: bytes start-end/total`, empty body on `HEAD`) and reject invalid/multi-range specs with `416` (`Content-Range: bytes */total`).
- **Bounded 64-shard cache & wire fast path**: Enforce `max_file_cache_bytes` and `max_cache_bytes`; use lazy prebuilt HTTP/1.1 wires only when response headers are empty, reason phrase is default, and no `Range` header is present.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/static_files/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-static-files --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-static-files --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
