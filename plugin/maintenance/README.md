<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-maintenance logo" height="120">

# hyperlane-plugin-maintenance

**Lock-Free Live Maintenance & Read-Only Mode Gate Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-maintenance)](https://crates.io/crates/hyperlane-plugin-maintenance)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-maintenance?style=flat-square)](https://docs.rs/hyperlane-plugin-maintenance)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-maintenance/latest/)

</div>

---

## Overview

`hyperlane-plugin-maintenance` enables zero-restart live switching between `Active`, `ReadOnly`, and `Maintenance` traffic modes for [`hyperlane`](../../README.md) servers (hook order `-109`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-maintenance
```

## Usage

```rust
use hyperlane_plugin_maintenance::{MaintenanceConfig, MaintenancePlugin};

fn setup_maintenance() {
    MaintenancePlugin::init(MaintenanceConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-maintenance --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-maintenance --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
