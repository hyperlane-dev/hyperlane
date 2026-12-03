# AGENTS.md — `hyperlane-cli`

Concise engineering and iteration guidelines for `hyperlane-cli` (`cli/`).
Global workspace rules live in [`../.agents/skills/hyperlane/SKILL.md`](../.agents/skills/hyperlane/SKILL.md) and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Developer CLI (`hyperlane` binary) delivering `hyperlane fmt`, `watch`, `new`, `template`, `help`, and `version`.
- **Dependencies**: `crate-cli`, `tokio`, `notify`, `log`, `thiserror`, `color-output`, `lombok-macros` (do NOT duplicate formatting engines already provided by `crate-cli`).
- **Layout**: Library entry `src/lib.rs`, binary entry `src/main.rs`, modules `command`, `config`, `fmt`, `help`, `logger`, `new`, `template`, `version`, `watch`; tests in `tests/`.

## Core Iteration Invariants

- `hyperlane fmt` MUST invoke `crate_cli::execute_unified_fmt` first (Prettier 3.7.4 + Taplo 0.7.0 alignment, `.prettierignore` honoring, no-op file preservation), followed by Hyperlane attribute normalization and `cargo fmt --all`.
- Preserve strict double-run idempotency: running `hyperlane fmt` twice followed by `hyperlane fmt --check` MUST produce zero diffs and exit `0`.
- Keep `new` and `template` scaffolds aligned with current `hyperlane` Rust 2024 APIs (`ServerHook`, `ServerConfig`, `Status`) and `rust-standards` layout rules.
- Ensure `watch` debounces reliably and cleanly terminates spawned child processes on rebuild or exit without leaking processes.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs` (zero comments), centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no direct `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `cli/README.md` (and root `README.md` if CLI commands/flags change) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-cli --all-features --all-targets -- -D warnings
cargo test -p hyperlane-cli --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
