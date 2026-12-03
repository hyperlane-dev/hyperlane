# AGENTS.md — `hyperlane-macros`

Concise engineering and iteration guidelines for `hyperlane-macros` (`macros/`).
Global workspace rules live in [`../.agents/skills/hyperlane/SKILL.md`](../.agents/skills/hyperlane/SKILL.md) and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Procedural attribute macro crate (`#[route]`, `#[request_middleware]`, `#[response_middleware]`, `#[hyperlane]`, `#[import]`, `#[send]`, `#[try_send]`, `#[flush]`, `#[reject]`, `#[host]`, `#[referer]`, `#[methods]`, request/response/context extractors).
- **Dependencies**: `proc-macro = true` crate depending strictly on `syn`, `quote`, and `proc-macro2` (`hyperlane` and `serde` in `[dev-dependencies]` only).
- **Layout**: Attribute macro modules in `src/` (`closed`, `common`, `context`, `filter`, `flush`, `from_stream`, `hook`, `host`, `hyperlane`, `import`, `inject`, `method`, `referer`, `reject`, `request`, `request_middleware`, `response`, `response_middleware`, `route`, `send`, `stream`, `upgrade`, `version`) exposed via `src/lib.rs`; tests in `tests/`.

## Core Iteration Invariants

- Every path emitted inside `quote!` / `quote_spanned!` MUST use fully qualified absolute paths (e.g. `::hyperlane::...`) and ZERO `use` statements (enforced by `verify_no_macro_use.py`).
- Keep macro expansions minimal with zero synthetic doc-comment bloat, clean spans, and actionable `syn::Error` diagnostics on invalid attribute syntax.
- Preserve `inventory` `HookType` submission for `#[route]`, `#[request_middleware]`, and `#[response_middleware]`, and preserve `#[hyperlane(server: Server)]` priority uniqueness validation and deterministic ordering.
- Keep generated handler wrappers aligned with `ServerHook` (`stream: &mut Stream, ctx: &mut Context`), `Status::Continue`/`Status::Reject`, and `ctx.build_response()`.
- Verify both happy-path expansions and malformed-input handling in `tests/` whenever changing macro syntax or codegen.

## Code & Documentation Standards

- Follow `rust-standards` (including proc-macro §16 rules): pure 9-keyword filenames, 3-section `mod.rs` (zero comments), centralized imports in `src/lib.rs` and `tests/mod.rs`, explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `macros/README.md` alongside any macro attribute or signature change.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-macros --all-features --all-targets -- -D warnings
cargo test -p hyperlane-macros --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
