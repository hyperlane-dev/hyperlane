<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-multipart logo" height="120">

# hyperlane-plugin-multipart

**Bounded Traversal-Proof RFC 7578 Multipart Upload Parser & Guard Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-multipart)](https://crates.io/crates/hyperlane-plugin-multipart)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-multipart?style=flat-square)](https://docs.rs/hyperlane-plugin-multipart)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-multipart/latest/)

</div>

---

## Overview

`hyperlane-plugin-multipart` parses and validates RFC 7578 `multipart/form-data` file uploads with strict part limits, filename sanitization, and magic-byte MIME verification for [`hyperlane`](../../README.md) services (hook order `-76`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-multipart
```

## Usage

```rust
use hyperlane_plugin_multipart::{MultipartConfig, MultipartPlugin};

fn setup_multipart() {
    MultipartPlugin::init(MultipartConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-multipart --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-multipart --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
