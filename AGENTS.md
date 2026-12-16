# AGENTS.md — Hyperlane Architecture & Standards

Mandatory architectural, formatting, coverage, verification, and documentation rules for `hyperlane`.

---

## 1. Project Architecture

`hyperlane` is a Rust 2024 Cargo workspace (`Cargo.toml`) delivering a cross-platform multi-protocol async HTTP server (`HTTP/1.x`, `HTTP/2`, `HTTP/3`), standalone HTTP client, procedural macro suite, developer CLI, benchmark harness, and opt-in plugin ecosystem.

- **Root-Cause Redesign Over Patchwork**: Fix architectural, protocol, transport, and performance flaws at their source in core and wire layers rather than layering workarounds in plugins or handlers.

| Layer         | Path           | Architectural Responsibility                                                          |
| :------------ | :------------- | :------------------------------------------------------------------------------------ |
| Facade        | `src/`         | Re-exports server core and procedural macros with no protocol or middleware logic.    |
| Constants     | `constant/`    | Zero-dependency canonical HTTP constants shared across the workspace.                 |
| Compression   | `compress/`    | Bounded compression codecs and content-encoding negotiation without runtime coupling. |
| Wire Types    | `type/`        | RFC-compliant HTTP wire types, parsers, builders, and transport primitives.           |
| HTTP Client   | `request/`     | Standalone sync and async HTTP client without server-core coupling.                   |
| Server Core   | `core/`        | Multi-protocol async server engine, router, context, OpenAPI metadata, and hooks.     |
| Proc Macros   | `macros/`      | Routing, lifecycle, middleware, and zero-runtime-overhead OpenAPI procedural macros.  |
| Developer CLI | `cli/`         | Workspace formatting, project scaffolding, template management, and watch tooling.    |
| Benchmarks    | `performance/` | Reproducible native and container throughput, latency, and allocation benchmarks.     |
| Plugin Suite  | `plugin/*/`    | Opt-in, mutually decoupled framework plugins with zero inter-plugin dependencies.     |

---

## 2. Core Engineering Standards

### 2.1 Protocol, API, Macro & Plugin Standards

- **Acyclic Layering & Encapsulation**: Keep one-way dependency flow from leaf crates to facade and independent plugins; keep internal transport/protocol modules and public struct fields crate-private behind generated accessors.
- **Wire & Lifecycle Contracts**: Keep hook registration synchronous, propagate bind failures, enforce strict RFC wire/decompression bounds, and flush response bytes before rejecting downstream hooks.
- **Opt-In Plugins & Zero-Overhead Macros**: Keep unconfigured plugins transparent, keep macro expansions fully qualified with zero `use` statements, and register OpenAPI metadata strictly at compile time with zero runtime QPS cost.

### 2.2 Quality, Coverage & Hygiene Standards

- **Rust & Testing Standards**: Follow `~/.agents/skills/rust-standards` and `~/.agents/skills/unit-testing-standards` without exception; exercise real wire bytes and reclaim all test listeners/processes.
- **100% Coverage & Lowercase CI**: Enforce 100% full and incremental line and branch coverage in CI (installing latest `crate-cli` via `cargo install --force crate-cli` without cache) and `.githooks/pre-commit`, keep `crate fmt` / `hyperlane fmt` / `cargo fmt` double-run idempotent, and keep all GitHub Actions workflow, job, and step names lowercase.
- **Pure English & Hook Parity**: Keep code, docs, commits, and PR text pure English per `~/.agents/skills/git-standards`, never commit build/cert/benchmark outputs, and never bypass `.githooks/`.

---

## 3. Governance, Skills & Verification

Keep human-facing `README.md` files strictly free of AI/agent governance per `~/.agents/skills/agents-standards`, and apply required global skills under `~/.agents/skills/`:

| Skill                    | Directory                                 | Domain                                                              |
| :----------------------- | :---------------------------------------- | :------------------------------------------------------------------ |
| `hyperlane`              | `~/.agents/skills/hyperlane`              | Hyperlane architecture, server/wire/plugin standards & release flow |
| `agents-standards`       | `~/.agents/skills/agents-standards`       | `AGENTS.md`, global skill, and `README.md` governance standards     |
| `rust-standards`         | `~/.agents/skills/rust-standards`         | Mandatory Rust module layout, typing, linting & safety gates        |
| `unit-testing-standards` | `~/.agents/skills/unit-testing-standards` | Test-first delivery and evidence-based correctness gates            |
| `git-standards`          | `~/.agents/skills/git-standards`          | Pure-English commits, hooks, PR lifecycle & merge gates             |

### Mandatory Pre-Merge Gate Sequence

1. **README & Benchmark Freshness**: Before every commit, update all root and sub-package `README.md` code examples to the latest syntax, keep content current, and re-run release benchmarks to refresh any published performance figures.
2. **Formatting**: Run `crate fmt` and `cargo run -p hyperlane-cli -- fmt` twice, then pass `crate fmt --check`, `cargo run -p hyperlane-cli -- fmt --check`, and `cargo fmt --all -- --check`.
3. **Static Analysis, Tests & Coverage**: Pass `cargo clippy --workspace --all-features --all-targets -- -D warnings`, `cargo test --workspace --all-features`, `cargo check --release --workspace --all-features`, `crate coverage --line-threshold 100 --branch-threshold 100 --inc-line-threshold 100 --inc-branch-threshold 100 --base-ref origin/master --show-missed`, plus `~/.agents/skills/rust-standards` and `~/.agents/skills/unit-testing-standards` gates.
4. **Version Bump & PR Delivery**: Bump `[workspace.package].version` and internal `[workspace.dependencies]` pins together, run `crate sync`, verify docs, and deliver via PR per `~/.agents/skills/git-standards`.
