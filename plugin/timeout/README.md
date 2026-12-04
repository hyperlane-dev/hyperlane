<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-timeout logo" height="120">

# hyperlane-plugin-timeout

**Global & Per-Route Request Deadline Budget & `504` Timeout Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-timeout)](https://crates.io/crates/hyperlane-plugin-timeout)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-timeout?style=flat-square)](https://docs.rs/hyperlane-plugin-timeout)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-timeout/latest/)

</div>

---

## Overview

`hyperlane-plugin-timeout` enforces global and per-prefix request deadline budgets with automatic `504 Gateway Timeout` conversion for [`hyperlane`](../../README.md) services (hook order `-112` / `82`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-timeout
```

## Usage

```rust
use hyperlane_plugin_timeout::{TimeoutConfig, TimeoutPlugin};

fn setup_timeout() {
    TimeoutPlugin::init(TimeoutConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-timeout --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-timeout --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
