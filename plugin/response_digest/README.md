<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-response-digest logo" height="120">

# hyperlane-plugin-response-digest

**Enterprise RFC 9530 Response Integrity (`Repr-Digest` & `Content-Digest`) Middleware Plugin for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-response-digest)](https://crates.io/crates/hyperlane-plugin-response-digest)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-response-digest?style=flat-square)](https://docs.rs/hyperlane-plugin-response-digest)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-response-digest/latest/)

</div>

---

## Overview

`hyperlane-plugin-response-digest` automatically stamps RFC 9530 structured-field `Repr-Digest` and `Content-Digest` integrity headers (`sha-256=:<base64>:` and `sha-512=:<base64>:`) on eligible Hyperlane HTTP responses with full `Want-Repr-Digest` and `Want-Content-Digest` client preference negotiation (`0..=10` priority weights), hardware-accelerated SHA-256 (`aarch64` SHA2 intrinsics with portable `ring` fallback), SIMD stack Base64 encoding, 256-bit first-byte prefix prefilter masks, 512-bit status-code bitmask gating, `Content-Type` and body-size bounds, segment-bounded path rules, keep-alive `Context` slot reuse, zero-future synchronous hooks (`#[request_middleware(-152)]` and `#[response_middleware(-14)]`), five enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

## Installation

```sh
cargo add hyperlane-plugin-response-digest
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
