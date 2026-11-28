<div align="center">

# hyperlane-plugin-concurrency

**Lock-Free In-Flight Concurrency Limiter & Adaptive Load-Shedding Plugin**

[![crates.io](https://flat.badgen.net/crates/v/hyperlane-plugin-concurrency)](https://crates.io/crates/hyperlane-plugin-concurrency)
[![docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-concurrency?style=flat-square)](https://docs.rs/hyperlane-plugin-concurrency)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-concurrency/latest/)

</div>

---

## Overview

Opt-in request (`-108`) and response (`85`) middleware enforcing lock-free atomic global and per-route-prefix in-flight concurrency caps, AIMD latency-driven adaptive load shedding, optional bounded wait queues via `tokio::sync::Semaphore`, prebuilt `503 Service Unavailable` + `Retry-After` wire responses, and leak-proof RAII `ConcurrencyPermit` guards stored in Hyperlane `Context` attributes (`ATTR_CONCURRENCY_PERMIT`) that release automatically on early `Status::Reject`, panics, or dropped connections.

This crate is a member of the [`hyperlane`](../../README.md) unified Rust 2024 workspace. All plugin crates are opt-in and transparent (`Status::Continue`) when unconfigured.

## Responsibilities & Module Layout

- `struct` / `enum` / `impl` — `ConcurrencyConfig`, `PrefixConcurrencyLimit`, `AdaptiveShedConfig`, `ConcurrencyLimiter`, `ConcurrencyPermit`, `ConcurrencyPlugin`, `ConcurrencyRequestHook` (`-108`), and `ConcurrencyResponseHook` (`85`)
- `fn` — Segment-boundary prefix normalization, lock-free atomic CAS slot acquisition, and EWMA/AIMD limit updates

## Installation

```sh
cargo add hyperlane-plugin-concurrency
```

## Verification

Run crate-scoped formatting, lint, and test gates from the workspace root:

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-concurrency --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-concurrency --all-features
```

## Documentation & Governance

- Project standards and release workflows live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
