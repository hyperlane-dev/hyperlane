<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-mcp logo" height="120">

# hyperlane-plugin-mcp

**Streamable HTTP Model Context Protocol (MCP) Server Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-mcp)](https://crates.io/crates/hyperlane-plugin-mcp)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-mcp?style=flat-square)](https://docs.rs/hyperlane-plugin-mcp)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-mcp/latest/)

</div>

---

## Overview

`hyperlane-plugin-mcp` embeds a Streamable HTTP Model Context Protocol (MCP) server directly into [`hyperlane`](../../README.md) services (hook order `-60`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-mcp
```

## Usage

```rust
use hyperlane_plugin_mcp::{McpPlugin, McpRegistry, McpServerConfig};

fn setup_mcp() {
    let registry: McpRegistry = McpRegistry::default();
    McpPlugin::init(McpServerConfig::default(), registry);
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-mcp --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-mcp --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
