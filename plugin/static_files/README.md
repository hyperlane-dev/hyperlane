<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-static-files logo" height="120">

# hyperlane-plugin-static-files

**Traversal-Proof Static File Server, Precompressed Sidecars & `Range` Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-static-files)](https://crates.io/crates/hyperlane-plugin-static-files)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-static-files?style=flat-square)](https://docs.rs/hyperlane-plugin-static-files)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-static-files/latest/)

</div>

---

## Overview

`hyperlane-plugin-static-files` serves static assets safely and rapidly from [`hyperlane`](../../README.md) servers with canonical path-traversal defense, hot-file caching, precompressed sidecars, and HTTP byte ranges (hook order `-55`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-static-files
```

## Usage

```rust
use hyperlane_plugin_static_files::{StaticFilesConfig, StaticFilesPlugin};

fn setup_static_files() -> Result<&'static StaticFilesPlugin, String> {
    StaticFilesPlugin::init(StaticFilesConfig::new("./public"))
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-static-files --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-static-files --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
