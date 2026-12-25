<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-waf logo" height="120">

# hyperlane-plugin-waf

**Zero-Allocation Compiled Aho-Corasick DFA Web Application Firewall Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-waf)](https://crates.io/crates/hyperlane-plugin-waf)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-waf?style=flat-square)](https://docs.rs/hyperlane-plugin-waf)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-waf/latest/)

</div>

---

## Overview

`hyperlane-plugin-waf` inspects incoming HTTP paths, query parameters, headers, and bodies with an alphabet-compressed Aho-Corasick flat-table DFA for [`hyperlane`](../../README.md) services (hook order `-103`). All rule sets execute in guaranteed linear `O(n)` time with zero per-request heap allocations, streaming percent-decoding evasion detection, `Block` and `Monitor` modes, lock-free atomic metrics, and prebuilt `403 Forbidden` HTTP/1.1 wire responses. It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-waf
```

## Usage

```rust
use hyperlane_plugin_waf::{WafConfig, WafMode, WafPlugin};

fn setup_waf() {
    WafPlugin::init(WafConfig::default().with_mode(WafMode::Block));
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-waf --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-waf --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
