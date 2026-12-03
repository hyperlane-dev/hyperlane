# AGENTS.md — `hyperlane-plugin-tenant`

Concise engineering and iteration guidelines for `hyperlane-plugin-tenant` (`plugin/tenant/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Multi-tenant isolation via header/subdomain/path extraction, `XxHash3_64` static registry, pluggable `TenantResolver`, `TenantContext` injection, and prebuilt `400`/`403`/`404` rejections (`TenantHook`).
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,enum,fn,impl,static,struct,trait}.rs` (`TENANT_PLUGIN` stays `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `TenantHook` (`#[hyperlane::request_middleware(-98)]`) MUST stay transparent (`Status::Continue`) when unconfigured or on `exempt_prefixes`, attach `TenantContext` (`ATTR_TENANT_CONTEXT`) on resolution, and flush prebuilt `400`/`404`/`403` wire bytes before returning `Status::Reject` on errors.
- **Deterministic extraction & lookup order**: Check segment-bounded `exempt_prefixes` first, then extract strictly in order: (1) configured header (default `x-tenant-id`), (2) single-label `Host` subdomain before `.base_domain` (case-insensitive, port stripped, nested dots rejected), (3) path segment after `path_prefix`, (4) `default_tenant`; resolve via static registry then `TenantResolver`.
- **Strict tenant ID validation**: Enforce `is_valid_tenant_id` (`1..=64` ASCII `[a-zA-Z0-9_-]`) on every extracted identifier before lookup.
- **Suspended tenant isolation**: Always fail closed with prebuilt `403 Forbidden` whenever a static or dynamic tenant resolves to `TenantStatus::Suspended`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/tenant/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-tenant --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-tenant --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
