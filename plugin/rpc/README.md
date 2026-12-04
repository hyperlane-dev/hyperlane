<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-rpc logo" height="120">

# hyperlane-plugin-rpc

**JSON-RPC 2.0 Async Method Router & Concurrent Batch Server Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-rpc)](https://crates.io/crates/hyperlane-plugin-rpc)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-rpc?style=flat-square)](https://docs.rs/hyperlane-plugin-rpc)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-rpc/latest/)

</div>

---

## Overview

`hyperlane-plugin-rpc` adds a specification-compliant JSON-RPC 2.0 HTTP server with async method routing, batch dispatch, and DoS limits to [`hyperlane`](../../README.md) services (hook order `-70`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-rpc
```

## Usage

```rust
use hyperlane_plugin_rpc::{RpcConfig, RpcPlugin, RpcRouter};

fn setup_rpc() {
    let router: RpcRouter = RpcRouter::default();
    RpcPlugin::init(RpcConfig::default(), router);
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-rpc --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-rpc --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
