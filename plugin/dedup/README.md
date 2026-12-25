<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-dedup logo" height="120">

# hyperlane-plugin-dedup

**64-Way Sharded Singleflight HTTP Request Coalescing Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-dedup)](https://crates.io/crates/hyperlane-plugin-dedup)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-dedup?style=flat-square)](https://docs.rs/hyperlane-plugin-dedup)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-dedup/latest/)

</div>

---

## Overview

`hyperlane-plugin-dedup` collapses thundering herds of concurrent identical in-flight `GET` and `HEAD` HTTP requests into a single leader execution for [`hyperlane`](../../README.md) services (hook orders `-79` / `-64`). Concurrent followers await a lock-free `OnceLock` response broadcast and receive the leader's captured response (with lazily prebuilt HTTP/1.1 wire sharing and full HTTP/2, HTTP/3, and `HEAD` compatibility) without duplicating downstream or upstream handler work. It supports bounded concurrent flights, configurable `Vary` headers, path/prefix and authenticated-request bypasses, follower wait timeouts, panic-safe RAII cleanup, `X-Dedup-Status` (`LEADER`/`COALESCED`/`BYPASS`) diagnostics, and lock-free atomic telemetry while remaining completely transparent (`Status::Continue`) until initialized.

## Installation

```sh
cargo add hyperlane-plugin-dedup
```

## Usage

```rust
use hyperlane_plugin_dedup::{DedupConfig, DedupPlugin};

fn setup_dedup() {
    DedupPlugin::init(
        DedupConfig::default()
            .with_max_inflight_flights(16_384)
            .with_wait_timeout_ms(10_000)
            .with_vary_headers(["accept-encoding"]),
    );
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-dedup --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-dedup --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
