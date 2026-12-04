<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-session logo" height="120">

# hyperlane-plugin-session

**64-Shard Bounded Session Store & HMAC-SHA256 Signed Cookie Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-session)](https://crates.io/crates/hyperlane-plugin-session)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-session?style=flat-square)](https://docs.rs/hyperlane-plugin-session)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-session/latest/)

</div>

---

## Overview

`hyperlane-plugin-session` provides high-concurrency session state management with optional HMAC-SHA256 signed cookies, dirty-tracked zero-write reads, and pluggable stores for [`hyperlane`](../../README.md) services (hook order `-85` / `-70`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-session
```

## Usage

```rust
use hyperlane_plugin_session::{SessionConfig, SessionPlugin};

fn setup_session() {
    SessionPlugin::init(SessionConfig::default());
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-session --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-session --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
