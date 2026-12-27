<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-replay-guard logo" height="120">

# hyperlane-plugin-replay-guard

**Enterprise Cryptographic Anti-Replay Nonce & Timestamp Window Middleware Plugin for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-replay-guard)](https://crates.io/crates/hyperlane-plugin-replay-guard)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-replay-guard?style=flat-square)](https://docs.rs/hyperlane-plugin-replay-guard)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-replay-guard/latest/)

</div>

---

## Overview

`hyperlane-plugin-replay-guard` enforces cryptographic anti-replay defense on incoming Hyperlane HTTP requests by validating a per-request nonce (`X-Nonce`) and Unix timestamp (`X-Timestamp`) window on configurable HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE` by default) with single-pass header extraction, 16-byte NEON/SSE2 and SWAR ASCII nonce format validation (`PrintableToken`, `Hex`, `Base64Url`), zero-allocation SWAR Unix timestamp parsing (auto-detected seconds or milliseconds), 64-shard cache-line-aligned bounded nonce replay tables with `O(1)` lazy TTL expiration and oldest-slot eviction, optional client IP or custom-header scoping via fast 64-bit WYHASH, frozen HTTP/1.1 `400`/`401`/`409` wire responses (full and `HEAD`) with HTTP/2 and HTTP/3 fallback, 256-bit first-byte prefix prefilter masks, `monitor_only` auditing, optional `X-Replay-Guard-Action` diagnostic response headers, keep-alive `ReplayGuardSummary` slot reuse, zero-future synchronous hooks (`#[request_middleware(-157)]` and `#[response_middleware(-9)]`), five enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

## Installation

```sh
cargo add hyperlane-plugin-replay-guard
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
