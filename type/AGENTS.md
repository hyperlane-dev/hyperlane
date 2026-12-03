# AGENTS.md — `http-type`

Concise engineering and iteration guidelines for `http-type` (`type/`).
Global workspace rules live in [`../.agents/skills/hyperlane/SKILL.md`](../.agents/skills/hyperlane/SKILL.md) and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: RFC 9110/9112 wire parsers and builders (`Request`, `Response`, `Stream`, `Body`, `Cookie`, `WebSocketFrame`, `Status`, `HttpStatus`, `Method`, `ContentType`, `FileExtension`) plus concurrent/hash utility wrappers.
- **Dependencies**: Internal `http-compress` and `http-constant` plus serialization/Tokio utilities. Do NOT depend on `hyperlane-core` or `http-request`.
- **Layout**: Public wire and type modules re-exported via `src/lib.rs` (along with `http-compress`, `http-constant`, `serde_json`, `tokio`); `pub(crate)` `chunked` (`fill_chunked_body`); tests in `tests/`.

## Core Iteration Invariants

- Maintain strict RFC 9110/9112 wire conformance: reject CRLF injection, invalid header names/values, and conflicting `Content-Length`/`Transfer-Encoding` request smuggling vectors.
- Keep `Transfer-Encoding: chunked` decoding strictly bounded (`fill_chunked_body`) while consuming chunk extensions and trailers cleanly.
- Preserve `HEAD`-aware and bodyless (`1xx`, `204`, `205`, `304`) serialization in `Response::build_wire` without breaking fast-path `200 OK` formatting.
- Keep `Request::matches_if_none_match` allocation-free for strong/weak ETag lists (repeated headers, quoted commas, and `*`).
- Preserve zero-init stack-buffer and SWAR hot paths (`Stream::fill_http_from_stream`, single-pass header parsing) without unsound `MaybeUninit` reads or regressions in real wire tests.
- Keep all fields on `pub` structs `pub(crate)` with generated `lombok-macros` accessors (`get_*`/`get_mut_*`/`set_*`).

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs` (zero comments), centralized imports in `src/lib.rs` and `tests/mod.rs`, explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`/`self.field`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `type/README.md` alongside any wire invariant or public API change.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p http-type --all-features --all-targets -- -D warnings
cargo test -p http-type --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
