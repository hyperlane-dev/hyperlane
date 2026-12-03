# AGENTS.md — `hyperlane-plugin-audit`

Concise engineering and iteration guidelines for `hyperlane-plugin-audit` (`plugin/audit/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Tamper-evident SHA-256 hash-chained security audit trail with bounded `InMemoryAuditSink`, pluggable `AuditSink`, header redaction, and `AuditRequestHook`/`AuditResponseHook`.
- **Dependencies**: Internal `hyperlane`; external `serde`, `serde_json`, `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct,trait}.rs` (`AUDIT_PLUGIN`, `AuditSha256`, and hook helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `AuditRequestHook` (`#[hyperlane::request_middleware(-118)]`) and `AuditResponseHook` (`#[hyperlane::response_middleware(92)]`) MUST stay transparent (`Status::Continue`) when `AUDIT_PLUGIN` is unconfigured and MUST NOT collide with sibling plugin priorities.
- **Atomic hash-chain serialization**: Read `last_hash`, compute `AuditSha256` over `sequence|timestamp_ms|prev_hash|method|path|status_code|actor|action|request_id`, and update `last_hash` inside a single `Mutex` critical section; keep field order/delimiter identical to `compute_record_hash` and `verify_audit_chain`.
- **Mandatory redaction**: Always redact configured `redact_headers` (defaulting to `Authorization` and `Cookie`, matched case-insensitively) to `"[REDACTED]"`.
- **Filter precedence & ring-buffer hygiene**: Evaluate `mutations_only`, then `exclude_prefixes`, then `include_prefixes` on segment boundaries; clamp `InMemoryAuditSink` capacity `>= 1` and drop evicted records outside the lock.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/audit/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-audit --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-audit --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
