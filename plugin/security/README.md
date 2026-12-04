<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-security logo" height="120">

# hyperlane-plugin-security

**Zero-Allocation HTTP Security Headers, Stateless CSRF & Request Hardening Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-security)](https://crates.io/crates/hyperlane-plugin-security)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-security?style=flat-square)](https://docs.rs/hyperlane-plugin-security)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-security/latest/)

</div>

---

## Overview

`hyperlane-plugin-security` hardens [`hyperlane`](../../README.md) applications with prebuilt browser security headers, stateless HMAC-SHA256 CSRF protection, and request-level traversal/host guards (hook order `-105` / `-75`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-security
```

## Usage

```rust
use hyperlane_plugin_security::{SecurityConfig, SecurityPlugin};

fn setup_security() {
    SecurityPlugin::init(SecurityConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-security --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-security --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
