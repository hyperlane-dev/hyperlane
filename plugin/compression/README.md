<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-compression logo" height="120">

# hyperlane-plugin-compression

**Full-Duplex Bounded Request Decompression & Response Compression Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-compression)](https://crates.io/crates/hyperlane-plugin-compression)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-compression?style=flat-square)](https://docs.rs/hyperlane-plugin-compression)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-compression/latest/)

</div>

---

## Overview

`hyperlane-plugin-compression` delivers full-duplex HTTP compression middleware for [`hyperlane`](../../README.md) services (hook order `-104` / `-55`), combining bounded inbound decompression with negotiated outbound compression. It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-compression
```

## Usage

```rust
use hyperlane_plugin_compression::{CompressionConfig, CompressionPlugin};

fn setup_compression() {
    CompressionPlugin::init(CompressionConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-compression --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-compression --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
