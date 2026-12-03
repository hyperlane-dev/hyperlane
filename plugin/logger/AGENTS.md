# AGENTS.md — `hyperlane-plugin-logger`

Concise engineering and iteration guidelines for `hyperlane-plugin-logger` (`plugin/logger/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Non-blocking buffered console/file logger (`LoggerPlugin`, `LoggerConfig`, `LogFormat::Plain`/`Json`, `LogSink`) implementing `log::Log` with `RequestLogger`/`ResponseLogger` hooks.
- **Dependencies**: Internal `hyperlane`; external `log`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait}.rs` (`CONFIG`, `WRITER_TX`, `DROPPED_RECORDS`, and SWAR sanitizers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `RequestLogger` (`#[hyperlane::request_middleware(-120)]`) and `ResponseLogger` (`#[hyperlane::response_middleware(100)]`, outermost response hook) MUST short-circuit with zero timing/formatting cost and return `Status::Continue` when `CONFIG` is unset or `!log_enabled!(Level::Info)`.
- **Log-forging & JSON escaping sanitization**: Escape `\r`, `\n`, `0x1b`, and control characters in plain logs (plus `"`/`\`/`\t` in JSON logs) via SWAR fast-path scanners to prevent CRLF log forging, ANSI escape injection, and broken JSON lines.
- **Non-blocking bounded writer**: Enqueue file writes via bounded `try_send` (`sync_channel`) to the background `"hyperlane-logger"` writer thread so request threads never block on disk I/O, tracking drops in `DROPPED_RECORDS` and preserving synchronous `Log::flush` ack barriers.
- **Ordered global initialization**: Install `log::set_logger(&LoggerPlugin)` BEFORE storing `WRITER_TX`/`CONFIG` and call `set_max_level` last, failing cleanly on duplicate init or foreign loggers.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/logger/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-logger --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-logger --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
