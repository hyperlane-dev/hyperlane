# AGENTS.md — `hyperlane-performance`

Concise engineering and iteration guidelines for `hyperlane-performance` (`performance/`).
Global workspace rules live in [`../.agents/skills/hyperlane/SKILL.md`](../.agents/skills/hyperlane/SKILL.md) and `~/.agents/skills/rust-standards/SKILL.md`.

## Scope & Module Boundaries

- **Role**: Official CPU-pinned native and Docker benchmark orchestrator, loadgen, control baseline, and `alloc-count` harness for `h1`, `h1-tls`, `h2c`, `h2-tls`, and `h3`.
- **Dependencies**: Internal `hyperlane` plus `h2`, `h3`, `h3-quinn`, `quinn`, `rustls`, `tokio-rustls`, `tokio`, `serde`/`serde_json`, `toml_edit`. Optional feature: `alloc-count`.
- **Layout**: Library (`certificate`, `config`, `context`, `report`, `runner`), binaries (`src/main.rs`, `src/bin/{server,control,loadgen}/main.rs`), `docker/Dockerfile.perf`, and `tests/`.

## Core Iteration Invariants

- Always measure baseline and candidate revisions in the same CPU-pinned window under identical concurrency, duration, and protocol settings; never claim gains from cross-run comparisons.
- Keep the counting global allocator strictly gated behind `--features alloc-count` so default release throughput benchmarks incur zero allocator-tracking overhead.
- Keep native orchestrator behavior synchronized with `docker/Dockerfile.perf` and `.github/workflows/perf.yml`.
- Reclaim all spawned `server`, `control`, and `loadgen` child processes and bound ports on normal exit or error.
- Never commit generated benchmark outputs or ephemeral TLS assets (`certs/`, `results/`, `results2/`).

## Code & Documentation Standards

- Follow `rust-standards`: pure 9-keyword filenames, 3-section `mod.rs` (zero comments), centralized imports in `src/lib.rs`, binary roots, and `tests/mod.rs`, `pub(crate)` struct fields with `lombok-macros` accessors (no direct `self.field`), explicit types on all `let`/closure bindings, zero `#[allow]`/`unwrap()`/`expect()`/`panic!()`, strict `Cargo.toml` dependency order, and comment-free tests in `tests/`.
- Keep all code, comments, docs, and commits pure English. Update `performance/README.md` alongside any CLI flag, scenario, or report schema change.

## Local Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-performance --all-features --all-targets -- -D warnings
cargo test -p hyperlane-performance --all-features
cargo check -p hyperlane-performance --release --features alloc-count
python3 ~/.agents/skills/rust-standards/scripts/staged_file_gate.py .
python3 ~/.agents/skills/rust-standards/scripts/verify_dep_order.py .
```
