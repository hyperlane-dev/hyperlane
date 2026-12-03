# AGENTS.md — `hyperlane-plugin-metrics`

Concise engineering and iteration guidelines for `hyperlane-plugin-metrics` (`plugin/metrics/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Lock-free atomic `Counter`, `Gauge`, and latency `Histogram` metrics registry with Prometheus OpenMetrics 0.0.4 `/metrics` scrape endpoint and `MetricsRequestHook`/`MetricsResponseHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct}.rs` (`METRICS_PLUGIN` and exposition formatting helpers stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `MetricsRequestHook` (`#[hyperlane::request_middleware(-115)]`) and `MetricsResponseHook` (`#[hyperlane::response_middleware(95)]`) MUST stay transparent (`Status::Continue`) when unconfigured.
- **Self-scrape isolation & `in_flight` integrity**: Intercept `config.endpoint` BEFORE incrementing `in_flight` or setting `ATTR_METRICS_STARTED_AT`, returning `Status::Reject` after sending `200` (`Cache-Control: no-store`, empty body on `HEAD`) or `401`; record completion in `MetricsResponseHook` ONLY when `ATTR_METRICS_STARTED_AT` exists so scrapes never skew totals or underflow `in_flight`.
- **Lock-free observation & finite histogram bounds**: Keep `Counter`/`Gauge`/`Histogram` observations completely lock-free (IEEE-754 CAS `atomic_f64_add`); filter non-finite bounds in `Histogram::new` and ignore non-finite samples in `observe`.
- **Constant-time scrape auth & lock-skipping render**: Verify optional `Authorization: Bearer <token>` via `constant_time_eq`, and preserve `Acquire`/`Release` `custom_*_count` fast checks so `render_prometheus` skips custom `RwLock` acquisitions when empty.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/metrics/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-metrics --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-metrics --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
