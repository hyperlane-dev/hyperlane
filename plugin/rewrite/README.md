<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-rewrite logo" height="120">

# hyperlane-plugin-rewrite

**Zero-Allocation HTTP URL Rewrite, Normalization & Redirect Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-rewrite)](https://crates.io/crates/hyperlane-plugin-rewrite)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-rewrite?style=flat-square)](https://docs.rs/hyperlane-plugin-rewrite)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-rewrite/latest/)

</div>

---

## Overview

`hyperlane-plugin-rewrite` provides canonical host/HTTPS enforcement, trailing-slash normalization, and fast URL rewrites/redirects for [`hyperlane`](../../README.md) services (hook order `-102`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-rewrite
```

## Usage

```rust
use hyperlane_plugin_rewrite::{RewriteConfig, RewriteError, RewritePlugin};

fn setup_rewrite() -> Result<&'static RewritePlugin, RewriteError> {
    RewritePlugin::init(RewriteConfig::default())
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-rewrite --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-rewrite --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
