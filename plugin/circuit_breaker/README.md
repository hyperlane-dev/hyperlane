<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-circuit-breaker logo" height="120">

# hyperlane-plugin-circuit-breaker

**Lock-Free Sliding-Window HTTP Circuit Breaker Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-circuit-breaker)](https://crates.io/crates/hyperlane-plugin-circuit-breaker)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-circuit-breaker?style=flat-square)](https://docs.rs/hyperlane-plugin-circuit-breaker)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-circuit-breaker/latest/)

</div>

---

## Overview

`hyperlane-plugin-circuit-breaker` protects [`hyperlane`](../../README.md) endpoints against cascading downstream failures using a lock-free atomic sliding-window state machine (hook order `-92` / `88`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-circuit-breaker
```

## Usage

```rust
use hyperlane_plugin_circuit_breaker::{CircuitBreakerConfig, CircuitBreakerPlugin};

fn setup_circuit_breaker() {
    CircuitBreakerPlugin::init(CircuitBreakerConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-circuit-breaker --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-circuit-breaker --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
