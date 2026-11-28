<div align="center">

# hyperlane-plugin-circuit-breaker

**Lock-Free Sliding-Window HTTP Circuit Breaker Plugin**

[![crates.io](https://flat.badgen.net/crates/v/hyperlane-plugin-circuit-breaker)](https://crates.io/crates/hyperlane-plugin-circuit-breaker)
[![docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-circuit-breaker?style=flat-square)](https://docs.rs/hyperlane-plugin-circuit-breaker)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-circuit-breaker/latest/)

</div>

---

## Overview

Opt-in request (`-92`) and response (`88`) middleware providing route/prefix-scoped HTTP circuit breaking backed by lock-free atomic sliding-window ring buffers, configurable response status failure predicates (default `5xx`), `Closed -> Open -> HalfOpen` atomic probe gating with RAII probe-slot guards, and prebuilt zero-allocation `503 Service Unavailable` + `Retry-After` wire responses.

This crate is a member of the [`hyperlane`](../../README.md) unified Rust 2024 workspace. All plugin crates are opt-in and transparent (`Status::Continue`) when unconfigured.

## Responsibilities & Module Layout

- `struct` / `enum` / `impl` — `BreakerRule`, `CircuitBreakerConfig`, `CircuitState`, `CircuitBreakerEngine`, `CircuitBreakerPlugin`, `CircuitBreakerRequestHook` (`-92`), and `CircuitBreakerResponseHook` (`88`)
- `fn` — Monotonic ring-bucket math, prefix boundary matching, and default `5xx` failure predicate

## Installation

```sh
cargo add hyperlane-plugin-circuit-breaker
```

## Verification

Run crate-scoped formatting, lint, and test gates from the workspace root:

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-circuit-breaker --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-circuit-breaker --all-features
```

## Documentation & Governance

- Project standards and release workflows live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
