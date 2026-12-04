<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-logger logo" height="120">

# hyperlane-plugin-logger

**Non-Blocking Buffered Console & File Request/Response Logger Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-logger)](https://crates.io/crates/hyperlane-plugin-logger)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-logger?style=flat-square)](https://docs.rs/hyperlane-plugin-logger)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-logger/latest/)

</div>

---

## Overview

`hyperlane-plugin-logger` provides non-blocking, sanitized request and response access logging to console, rotating files, or custom sinks for [`hyperlane`](../../README.md) applications (hook order `-120` / `100`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-logger
```

## Usage

```rust
use hyperlane_plugin_logger::{LoggerConfig, LoggerPlugin};

fn setup_logger() -> Result<(), String> {
    LoggerPlugin::init(LoggerConfig::default())
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-logger --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-logger --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
