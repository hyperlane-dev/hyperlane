<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-idempotency logo" height="120">

# hyperlane-plugin-idempotency

**HTTP `Idempotency-Key` Replay & Concurrent Duplicate Guard Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-idempotency)](https://crates.io/crates/hyperlane-plugin-idempotency)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-idempotency?style=flat-square)](https://docs.rs/hyperlane-plugin-idempotency)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-idempotency/latest/)

</div>

---

## Overview

`hyperlane-plugin-idempotency` guards mutating [`hyperlane`](../../README.md) endpoints against duplicate retries using `Idempotency-Key` payload fingerprinting, in-flight locking, and response replay (hook order `-78` / `-60`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-idempotency
```

## Usage

```rust
use hyperlane_plugin_idempotency::{IdempotencyConfig, IdempotencyPlugin};

fn setup_idempotency() {
    IdempotencyPlugin::init(IdempotencyConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-idempotency --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-idempotency --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
