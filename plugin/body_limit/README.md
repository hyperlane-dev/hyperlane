<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-body-limit logo" height="120">

# hyperlane-plugin-body-limit

**Granular Global, Path-Prefix & MIME Request Payload Size Limiter Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-body-limit)](https://crates.io/crates/hyperlane-plugin-body-limit)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-body-limit?style=flat-square)](https://docs.rs/hyperlane-plugin-body-limit)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-body-limit/latest/)

</div>

---

## Overview

`hyperlane-plugin-body-limit` enforces zero-allocation request body size limits globally, per path prefix, and per MIME type for [`hyperlane`](../../README.md) servers (hook order `-106`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-body-limit
```

## Usage

```rust
use hyperlane_plugin_body_limit::{BodyLimitConfig, BodyLimitPlugin};

fn setup_body_limit() {
    BodyLimitPlugin::init(BodyLimitConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-body-limit --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-body-limit --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
