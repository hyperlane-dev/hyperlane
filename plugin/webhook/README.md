<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-webhook logo" height="120">

# hyperlane-plugin-webhook

**Constant-Time HMAC-SHA256 Webhook Verification & Replay-Defense Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-webhook)](https://crates.io/crates/hyperlane-plugin-webhook)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-webhook?style=flat-square)](https://docs.rs/hyperlane-plugin-webhook)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-webhook/latest/)

</div>

---

## Overview

`hyperlane-plugin-webhook` authenticates inbound HTTP webhooks using pure-Rust precomputed-midstate HMAC-SHA256 signatures, timestamp skew guards, and a 64-shard replay cache for [`hyperlane`](../../README.md) services (hook order `-58`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-webhook
```

## Usage

```rust
use hyperlane_plugin_webhook::{WebhookConfig, WebhookPlugin};

fn setup_webhook() {
    WebhookPlugin::init(WebhookConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-webhook --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-webhook --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
