<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-tracing logo" height="120">

# hyperlane-plugin-tracing

**Lock-Free W3C Trace Context, `X-Request-Id` & `Server-Timing` Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-tracing)](https://crates.io/crates/hyperlane-plugin-tracing)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-tracing?style=flat-square)](https://docs.rs/hyperlane-plugin-tracing)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-tracing/latest/)

</div>

---

## Overview

`hyperlane-plugin-tracing` propagates W3C Trace Context (`traceparent`/`tracestate`), generates lock-free 128-bit trace IDs, stamps `X-Request-Id` and `Server-Timing` headers, and exports `SpanRecord` spans for [`hyperlane`](../../README.md) services (hook order `-130` / `90`). It is opt-in and transparent (`Status::Continue`) when unconfigured.

## Installation

```sh
cargo add hyperlane-plugin-tracing
```

## Usage

```rust
use hyperlane_plugin_tracing::TracingPlugin;

fn setup_tracing() {
    TracingPlugin::init_default();
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-tracing --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-tracing --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
