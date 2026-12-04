<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-audit logo" height="120">

# hyperlane-plugin-audit

**Tamper-Evident SHA-256 Hash-Chained Security Audit Trail Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-audit)](https://crates.io/crates/hyperlane-plugin-audit)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-audit?style=flat-square)](https://docs.rs/hyperlane-plugin-audit)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-audit/latest/)

</div>

---

## Overview

`hyperlane-plugin-audit` records tamper-evident SHA-256 hash-chained HTTP security audit trails for [`hyperlane`](../../README.md) services (hook order `-118` / `92`). Like all Hyperlane plugins, it is opt-in and transparent (`Status::Continue`) until initialized.

## Installation

```sh
cargo add hyperlane-plugin-audit
```

## Usage

```rust
use hyperlane_plugin_audit::{AuditConfig, AuditPlugin};

fn setup_audit() {
    AuditPlugin::init(AuditConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-audit --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-audit --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
