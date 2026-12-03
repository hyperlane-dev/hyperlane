# AGENTS.md — `http-request`

Concise engineering and iteration guidelines for `http-request` (`request/`).
Global workspace rules live in [`../.agents/skills/hyperlane/SKILL.md`](../.agents/skills/hyperlane/SKILL.md) and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Sync and Tokio-async HTTP/1.1 + HTTP/2 client (`HttpClient`, `HttpClientBuilder`, `RequestBuilder`, `HttpResponse`) with keep-alive pooling, TLS session resumption, custom PEM roots, retries, form/multipart uploads, and HTTP/SOCKS5 proxies.
- **Dependencies**: Internal `http-type` plus `h2`, `http`, `bytes`, `rustls`, `tokio-rustls`, `webpki-roots`, `serde`/`serde_json`, `lombok-macros`. Do NOT depend on `hyperlane-core`.
- **Layout**: Public `client`, `common`, `request`, `response`; `pub(crate)` `pool`, `protocol`, `tls`; internal `utils`; tests in `tests/`.

## Core Iteration Invariants

- Keep `pool`, `protocol`, and `tls` internals `pub(crate)`; expose capabilities cleanly through `HttpClient`, `RequestBuilder`, and `HttpResponse`.
- Maintain feature and error parity across sync and async transports as well as HTTP/1.1 and HTTP/2 (`h2`) paths.
- Enforce RFC 9110/3986 redirect safety: bound redirect hops, detect loops, and strip sensitive headers (`Authorization`, `Cookie`) on cross-origin redirects.
- Preserve multi-`Set-Cookie` headers, single-pass chunked/compressed decoding (bounded by `http-compress` limits), and zero-copy response body helpers.
- Avoid global lock contention or per-request wall-clock sweep churn in the 16-stripe keep-alive connection pool.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs` (zero comments), centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no direct `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `request/README.md` alongside any public API or client behavior change.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p http-request --all-features --all-targets -- -D warnings
cargo test -p http-request --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
