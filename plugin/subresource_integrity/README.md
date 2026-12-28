<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-subresource-integrity logo" height="120">

# hyperlane-plugin-subresource-integrity

**Enterprise W3C Subresource Integrity (`SRI`) & `Integrity-Policy` Middleware Plugin for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-subresource-integrity)](https://crates.io/crates/hyperlane-plugin-subresource-integrity)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-subresource-integrity?style=flat-square)](https://docs.rs/hyperlane-plugin-subresource-integrity)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-subresource-integrity/latest/)

</div>

---

## Overview

`hyperlane-plugin-subresource-integrity` provides enterprise W3C Subresource Integrity (SRI) verification and `Integrity-Policy` / `Integrity-Policy-Report-Only` enforcement for Hyperlane servers:

- **Cryptographic SRI Digests**: Computes and verifies `sha256-...`, `sha384-...`, and `sha512-...` digests using ARMv8 hardware SHA-256 (`ring` fallback for portable SHA-256/SHA-384/SHA-512), stack-allocated SIMD Base64 encoding (ARM64 NEON / x86_64 compile-time SSSE3 / scalar fallback), and constant-time SIMD digest comparison.
- **W3C `Integrity-Policy` & `Integrity-Policy-Report-Only`**: Emits pre-compiled `blocked-destinations=(script style)`, `sources=(inline)`, and `endpoints=(...)` policy headers and validates structured policy syntax.
- **Inbound SRI Header & Body Verification**: Validates client-provided `X-SRI-Digest` / `Sec-SRI-Integrity` headers, enforces minimum algorithm strength and pinned path digests, and verifies request bodies on demand.
- **64-Shard `XxHash3_64` Response Stamping Cache**: Optionally stamps `X-Content-SRI` on matched static, script, and stylesheet responses with 128-byte cache-line-aligned 64-shard caching.
- **Zero-Allocation Hot Paths**: Segment-bounded path and extension rules with 256-bit prefilter masks, keep-alive `Context` summary slot reuse, frozen HTTP/1.1 `400` / `403` / `422` full and `HEAD` wire frames, zero-future synchronous hooks (`#[request_middleware(-182)]` and `#[response_middleware(-90)]`), five curated enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

## Installation

```sh
cargo add hyperlane-plugin-subresource-integrity
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
