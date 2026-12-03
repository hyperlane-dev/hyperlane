# AGENTS.md — `hyperlane-core`

Concise engineering and iteration guidelines for `hyperlane-core` (`core/`).
Global workspace rules live in [`../.agents/skills/hyperlane/SKILL.md`](../.agents/skills/hyperlane/SKILL.md) and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Multi-protocol async HTTP/1.x, HTTP/2 (`h2c`/`h2`), and HTTP/3 (QUIC) server engine with radix/regex routing, `Context`, `ServerHook` lifecycle, and Linux `io_uring` transport.
- **Dependencies**: Internal `http-type` plus `h2`, `http`, `quinn`, `rustls`, `tokio`, `socket2`, `regex`, `inventory`, `lombok-macros`, and Linux-only `io-uring`/`libc`.
- **Layout**: Public `config`, `context`, `error`, `hook`, `route`, `server` (re-exporting `http-type` and `inventory`); `pub(crate)` `listener`, `protocol` (`constants`, `http2`, `http3/{qpack,shard,stream}`, `inline`, `pump`, `request`, `response`, `transport`, `uring`), `tls`; tests in `tests/`.

## Core Iteration Invariants

- Keep `listener`, `protocol`, and `tls` strictly `pub(crate)`. Implement all wire and transport fixes inside `core/src/protocol/`, never as workarounds in route handlers or plugins.
- Keep `Server::route::<H>(path)` and middleware registrations synchronous (`&mut Self`; never `.await`).
- `Server::run().await` returns `Result<ServerControlHook, Box<ServerError>>`; always propagate bind and listener failures rather than swallowing them.
- Preserve `ServerHook::new(stream, ctx)` / `handle(self, stream, ctx)` (`stream` first), `ctx.build_response()` HEAD-aware serialization, and the contract that hooks send wire bytes before returning `Status::Reject`.
- Maintain RFC 9110/9112/9113/9114 invariants across H1/H2/H3/io_uring: bodyless `1xx`/`204`/`205`/`304`, `Expect: 100-continue`, bounded chunked decoding, request smuggling rejection, keep-alive `Context` resets, and zero-alloc `RouteMatcher::try_match_path_into`.
- Exercise real request/response wire bytes for every protocol or transport change, and reclaim all task-owned listeners/sockets before test exit.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs` (zero comments), centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no direct `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `core/README.md` (and root `README.md` for protocol changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-core --all-features --all-targets -- -D warnings
cargo test -p hyperlane-core --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
