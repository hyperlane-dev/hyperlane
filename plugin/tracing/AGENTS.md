# AGENTS.md — `hyperlane-plugin-tracing`

Concise engineering and iteration guidelines for `hyperlane-plugin-tracing` (`plugin/tracing/`).
Global rules live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md), [`../README.md`](../README.md), and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Lock-free 128-bit W3C Trace Context (`traceparent`/`tracestate`), `X-Request-Id` correlation, `Server-Timing`, pluggable `SpanExporter`, and outermost `TracingRequestHook`/`TracingResponseHook`.
- **Dependencies**: Internal `hyperlane`; external `lombok-macros`.
- **Layout**: `src/{lib,const,fn,impl,static,struct,trait}.rs` (`TRACING_PLUGIN`, `TRACE_SEQ`/`TRACE_SEED`, and thread-local `LOCAL_TRACE_SEQ` stay `pub(crate)`); tests in `tests/`.

## Core Iteration Invariants

- **Hook contract & order**: `TracingRequestHook` (`#[hyperlane::request_middleware(-130)]`, outermost request hook) and `TracingResponseHook` (`#[hyperlane::response_middleware(90)]`) MUST remain transparent (`Status::Continue`) when unconfigured.
- **W3C Trace Context conformance**: Enforce exact 55-byte `vv-<32hex>-<16hex>-<2hex>` format, reject version `0xff`, non-hex bytes, and all-zero `trace_id`/`parent_span_id`, lowercase hex, preserve `tracestate`, and always mint a fresh non-zero local `span_id`.
- **Contention-free ID generation & stack formatting**: Claim disjoint 24-bit per-thread sequence blocks (`LOCAL_TRACE_SEQ`) mixed with SplitMix64 + process seed to avoid cross-core atomic contention; keep `format_traceparent_stack` (55B) and `format_server_timing_stack` (128B) heap-free.
- **Early correlation seeding & keep-alive reuse**: Emit `traceparent` and `X-Request-Id` on entry before downstream short-circuits, restore if cleared on exit, recycle unique `Arc<TraceContext>` slots in place, and skip `Instant::now()` when `!emit_server_timing && exporters.is_empty()`.

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs`, centralized imports in `src/lib.rs` and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, `pub` before `pub(crate)` in `const.rs`/`static.rs`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `plugin/tracing/README.md` (and `plugin/README.md` / root `README.md` if hook order or public surface changes) in the same commit.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-tracing --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-tracing --all-features
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
