<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-env logo" height="120">

# hyperlane-plugin-env

**Zero-Dependency `.env` Parser, Typed Config Loader & `ServerConfig` Builder Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-env)](https://crates.io/crates/hyperlane-plugin-env)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-env?style=flat-square)](https://docs.rs/hyperlane-plugin-env)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-env/latest/)

</div>

---

## Overview

`hyperlane-plugin-env` loads layered environment configuration, parses `.env` files, protects secrets in logs, and builds Hyperlane `ServerConfig` instances directly from `HYPERLANE_*` environment variables for [`hyperlane`](../../README.md) services.

## Installation

```sh
cargo add hyperlane-plugin-env
```

## Usage

```rust
use hyperlane_plugin_env::EnvPlugin;

fn setup_env() {
    let plugin: EnvPlugin = EnvPlugin::new();
    EnvPlugin::init(plugin);
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-env --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-env --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
