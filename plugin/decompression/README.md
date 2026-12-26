<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-decompression logo" height="120">

# hyperlane-plugin-decompression

**Zero-Allocation Bypass Request Body Decompression & Zip-Bomb Defense Engine for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-decompression)](https://crates.io/crates/hyperlane-plugin-decompression)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-decompression?style=flat-square)](https://docs.rs/hyperlane-plugin-decompression)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-decompression/latest/)

</div>

---

## Overview

`hyperlane-plugin-decompression` is an opt-in request decompression and zip-bomb defense middleware for [`hyperlane`](../../README.md). It inspects incoming `Content-Encoding` headers (`gzip`, `deflate`, `br`, `zstd`, and bounded chained multi-encoding), streams bounded decompression to stop zip-bomb amplification mid-stream before memory exhaustion, rewrites `Content-Length` while stripping `Content-Encoding`, and bypasses uncompressed or empty-body requests synchronously with zero heap allocations.

## Highlights

- **Zero-Allocation Hot-Path Bypass (`try_handle_sync`)**: Uncompressed, empty-body, out-of-scope, `identity`, or disabled requests complete inline with zero futures and zero allocations.
- **Hard Zip-Bomb DoS Defense**: Streaming chunk-by-chunk decompression enforces both `max_decompressed_bytes` and `max_expansion_ratio` (with configurable `ratio_exempt_bytes` for tiny payloads) across single and chained layers, aborting mid-stream with `413 Payload Too Large` before allocating unbounded memory.
- **Chained Multi-Encoding**: Decodes comma-separated and multi-header `Content-Encoding` chains (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`, `identity`) in RFC 9110 reverse application order up to a configurable `max_chain_depth`.
- **SIMD Header Validation**: 16-byte NEON (`aarch64`) / SSE2 (`x86_64`) plus 8-byte SWAR validation rejects malformed header tokens and control bytes at compile time and request time (`400 Bad Request` / `415 Unsupported Media Type`).
- **Frozen HTTP/1.1 Wire Responses with H2/H3/HEAD Fallback**: Pre-serialized `413`, `415`, and `400` responses (body and `HEAD`-only variants) avoid per-rejection formatting overhead on HTTP/1.1 while preserving native HTTP/2, HTTP/3, and `HEAD` framing.
- **Enforce & Monitor Modes**: Validate and collect telemetry without mutating or rejecting requests in `Monitor` mode, plus a lock-free `AtomicBool` kill-switch and optional non-blocking `DecompressionObserver`.
- **32-Stripe Atomic Telemetry**: Cache-line-aligned (`#[repr(align(128))]`) per-worker stripes track `decompressed`, `rejected_zip_bomb`, `rejected_unsupported`, `rejected_corrupt`, `bytes_in`, `bytes_out`, and `skipped`.

## Installation

```toml
[dependencies]
hyperlane = "24.19.0"
hyperlane-plugin-decompression = "24.19.0"
```

## Quick Start

```rust
use hyperlane::Server;
use hyperlane_plugin_decompression::{DecompressionConfig, DecompressionPlugin};

async fn start_server() -> Result<(), Box<dyn std::error::Error>> {
    let config = DecompressionConfig::default()
        .with_max_decompressed_bytes(8 * 1024 * 1024)
        .with_max_expansion_ratio(100)
        .with_max_chain_depth(3);
    let _engine = DecompressionPlugin::init(config)?;
    let server = Server::default();
    let _hook = server.run().await?;
    Ok(())
}
```

## Hook Priority

- `DecompressionRequestHook`: `#[request_middleware(-77)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
