<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-negotiate logo" height="120">

# hyperlane-plugin-negotiate

**Explicit `Accept-Encoding` Compression & Conditional `304` Negotiation Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-negotiate)](https://crates.io/crates/hyperlane-plugin-negotiate)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-negotiate?style=flat-square)](https://docs.rs/hyperlane-plugin-negotiate)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-negotiate/latest/)

</div>

---

## Overview

`hyperlane-plugin-negotiate` provides explicit response content-coding negotiation and conditional `304 Not Modified` entity-tag middleware for [`hyperlane`](../../README.md) applications. It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-negotiate
```

## Usage

```rust
use hyperlane_plugin_negotiate::{CompressConfig, CompressMiddleware};

fn setup_negotiate() -> Result<(), String> {
    CompressMiddleware::init(CompressConfig::default())
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-negotiate --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-negotiate --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
