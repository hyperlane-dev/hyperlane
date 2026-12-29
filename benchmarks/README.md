<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-benchmarks logo" height="120">

# hyperlane-benchmarks

**Multi-Protocol Throughput, Latency & Allocation Benchmark Harness**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-benchmarks)](https://crates.io/crates/hyperlane-benchmarks)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-benchmarks?style=flat-square)](https://docs.rs/hyperlane-benchmarks)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../LICENSE)

[Workspace Overview](../README.md) · [API Docs](https://docs.rs/hyperlane-benchmarks/latest/)

</div>

---

## Overview

`hyperlane-benchmarks` is the reproducible multi-protocol load generator, control baseline, and allocation-counting benchmark harness for [`hyperlane`](../README.md), measuring HTTP/1.1, HTTP/1.1 TLS, HTTP/2 (`h2c`/`h2`), HTTP/3 (QUIC), and per-request heap allocations.

## Installation

```sh
cargo install hyperlane-benchmarks
```

## Usage

```sh
cargo run --release -p hyperlane-benchmarks --bin hyperlane-benchmarks -- --help
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-benchmarks --all-features --all-targets -- -D warnings
cargo test -p hyperlane-benchmarks --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
