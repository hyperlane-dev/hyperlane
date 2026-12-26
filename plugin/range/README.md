<div align="center">

# hyperlane-plugin-range

**Zero-Allocation Hot-Path RFC 9110 HTTP Range Requests & Partial Content Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-range)](https://crates.io/crates/hyperlane-plugin-range)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-range?style=flat-square)](https://docs.rs/hyperlane-plugin-range)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-range` adds production-grade RFC 9110 §14 HTTP Range Requests and `206 Partial Content` slicing to any Hyperlane server without altering existing handlers.

- **Automatic `Accept-Ranges: bytes` Advertisement**: Announces byte-range support on eligible `200 OK` responses when not already set.
- **Strict RFC 9110 §14.1.2 Parser**: Supports explicit `start-end`, open-ended `start-`, suffix `-N`, and multi-range `multipart/byteranges` requests with deterministic boundary framing and a configurable `max_ranges` guard against Range-DoS amplification.
- **Full `If-Range` Conditional Validation (RFC 9110 §13.1.5)**: Enforces strong ETag comparison (rejecting weak `W/` tags) and HTTP-date `Last-Modified` matching, transparently falling back to full `200 OK` on mismatch.
- **Prebuilt Frozen HTTP/1.1 `416` Wire Responses**: Emits `416 Range Not Satisfiable` with exact `Content-Range: bytes */<total>` directly on HTTP/1.1 (`GET` and `HEAD`), and structured `Response` framing on HTTP/2 and HTTP/3.
- **SIMD Hot Path & Striped Telemetry**: Uses 16-byte NEON/SSE2 (8-byte SWAR fallback) range validation, a zero-future `try_handle_sync` fast path, route/method/min-body-size scoping, `Enabled`/`Monitor` modes, and 32-stripe cache-line-aligned atomic metrics.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_range::{RangeConfig, RangePlugin};

fn init_range() {
    RangePlugin::init(
        RangeConfig::default()
            .with_prefix_path("/media")
            .with_min_body_size(1024)
            .with_max_ranges(8),
    )
    .expect("valid range configuration");
}
```

## Hook Priority

- `RangeResponseHook`: `#[response_middleware(-54)]` (runs after ETag, Content Negotiation, Early Hints, and Compression hooks, before response writers).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
