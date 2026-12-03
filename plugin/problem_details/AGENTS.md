# AGENTS.md — `hyperlane-plugin-problem-details`

Concise engineering and iteration guidelines for `hyperlane-plugin-problem-details` (`plugin/problem_details/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: RFC 9457 (`application/problem+json; charset=utf-8`) error response builder (`ProblemDetails`) and automatic `4xx`/`5xx` normalizer (`ProblemDetailsPlugin`, `ProblemDetailsHook`).
- **Dependencies**: Internal `hyperlane`; external `serde`, `serde_json`, `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct}.rs` (`PROBLEM_DETAILS_PLUGIN` stays `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `ProblemDetailsHook` (`#[hyperlane::response_middleware(-62)]`) MUST run BEFORE `IdempotencyResponseHook` (`-60`), `MetricsResponseHook` (`95`), and `ResponseLogger` (`100`) and always return `Status::Continue` (transparent when unconfigured).
- **Zero-overhead `2xx`/`3xx` fast path & no clobbering**: Return `false` immediately when `!auto_normalize || status < 400`; for `>= 400`, never overwrite responses already carrying `application/problem+json` or any non-empty non-`text/plain` body.
- **Default `5xx` detail masking**: Redact raw plain-text details (`detail: None`) on `status >= 500` whenever `mask_server_error_details` is true (default) to prevent internal error leakage, while preserving trimmed UTF-8 `4xx` plain-text details.
- **RFC 9457 payload contract**: Emit `application/problem+json; charset=utf-8` with `type`, `title`, `status`, optional `detail`/`instance` (omitted when `None`), and deterministic `BTreeMap` `extensions`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/problem_details/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-problem-details --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-problem-details --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
