<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane logo" height="120">

# hyperlane-plugin-url-normalize

**Enterprise RFC 3986 URL Normalization & Canonicalization Middleware Plugin for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-url-normalize)](https://crates.io/crates/hyperlane-plugin-url-normalize)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-url-normalize?style=flat-square)](https://docs.rs/hyperlane-plugin-url-normalize)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-url-normalize` is an opt-in, zero-allocation hot-path RFC 3986 URL normalization and canonicalization middleware for [Hyperlane](../../README.md).

### Key Capabilities

- **Zero-Allocation Canonical Fast Path**: Single-pass 16-byte ARM64 NEON / 16-byte x86_64 SSE2 / 8-byte SWAR scanner detects already-canonical paths (`//`, `/.`, `%`, uppercase when `lowercase_path`, trailing-slash mismatch, control bytes, and backslashes) and returns `AlreadyCanonical` with zero heap allocations.
- **Full RFC 3986 Normalization**: Duplicate slash collapsing (`//` -> `/`), dot-segment resolution (`/.` and `/..` with root clamping), percent-encoding hex uppercasing (`%2f` -> `%2F`), optional RFC 3986 unreserved-byte decoding (`A-Za-z0-9-._~`), optional ASCII path lowercasing, trailing-slash canonicalization (`Preserve` / `Add` / `Strip`), and deterministic query-parameter sorting and empty-query stripping.
- **Flexible Action Modes**: `Rewrite` (in-place request mutation), `Redirect` (`301`/`302`/`307`/`308` with stack-buffered HTTP/1.1 wire frames and HTTP/2/HTTP/3/HEAD fallbacks), and `AuditOnly` (monitor mode).
- **Enterprise Routing & Safety**: Segment-bounded `excluded_paths` and `excluded_prefixes` with 256-bit byte-1 prefilter masks, safe-method redirect gating (`GET`/`HEAD` default), optional `X-Url-Normalized` diagnostic response header, keep-alive `Context` slot reuse, 5 curated presets, zero-future `try_handle_sync` hooks (`-153` / `-13`), and 32-stripe `#[repr(align(128))]` atomic telemetry.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_url_normalize::*;

#[hyperlane(server: Server, config: ServerConfig)]
#[tokio::main]
async fn main() -> Result<(), Box<ServerError>> {
    UrlNormalizePlugin::init_preset(UrlNormalizePreset::CanonicalRedirect)
        .expect("url normalize init failed");
    config.set_address("127.0.0.1:3000");
    server.server_config(config);
    let control: ServerControlHook = server.run().await?;
    control.wait().await;
    Ok(())
}
```

## Hook Priorities

| Hook                       | Registration                  | Priority |
| :------------------------- | :---------------------------- | :------- |
| `UrlNormalizeRequestHook`  | `#[request_middleware(-153)]` | `-153`   |
| `UrlNormalizeResponseHook` | `#[response_middleware(-13)]` | `-13`    |

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
