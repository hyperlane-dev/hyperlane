<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-graphql logo" height="120">

# hyperlane-plugin-graphql

**Zero-External-Parser GraphQL over HTTP Server Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-graphql)](https://crates.io/crates/hyperlane-plugin-graphql)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-graphql?style=flat-square)](https://docs.rs/hyperlane-plugin-graphql)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-graphql/latest/)

</div>

---

## Overview

`hyperlane-plugin-graphql` embeds a zero-external-parser GraphQL over HTTP (`POST`/`GET`) engine directly into [`hyperlane`](../../README.md) services (hook order `-62`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-graphql
```

## Usage

```rust
use hyperlane_plugin_graphql::{GraphqlConfig, GraphqlPlugin};

fn setup_graphql() {
    let plugin: GraphqlPlugin = GraphqlPlugin::new(GraphqlConfig::default());
    GraphqlPlugin::init(plugin);
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-graphql --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-graphql --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
