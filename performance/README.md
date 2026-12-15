<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-performance logo" height="120">

# hyperlane-performance

**Multi-Protocol Throughput, Latency & Allocation Benchmark Harness**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-performance)](https://crates.io/crates/hyperlane-performance)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-performance?style=flat-square)](https://docs.rs/hyperlane-performance)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/hyperlane-performance/latest/)

</div>

---

## Overview

`hyperlane-performance` is the reproducible multi-protocol load generator, control baseline, and allocation-counting benchmark harness for [`hyperlane`](../README.md), measuring HTTP/1.1, HTTP/1.1 TLS, HTTP/2 (`h2c`/`h2`), HTTP/3 (QUIC), and per-request heap allocations.

## Installation

```sh
cargo install hyperlane-performance
```

## Usage

```sh
cargo run --release -p hyperlane-performance --bin hyperlane-performance -- --help
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-performance --all-features --all-targets -- -D warnings
cargo test -p hyperlane-performance --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
