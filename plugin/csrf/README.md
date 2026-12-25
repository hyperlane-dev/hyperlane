<div align="center">

# hyperlane-plugin-csrf

**Zero-Allocation Constant-Time CSRF Protection Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-csrf)](https://crates.io/crates/hyperlane-plugin-csrf)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-csrf?style=flat-square)](https://docs.rs/hyperlane-plugin-csrf)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Ecosystem](../README.md) · [Workspace Overview](../../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-csrf/latest/)

</div>

---

## Overview

`hyperlane-plugin-csrf` provides layered Cross-Site Request Forgery defense for [`hyperlane`](../../README.md) with zero per-request heap allocations on the hot path:

- **O(1) Safe-Method Short-Circuit**: Bitmask check skips header scans and cryptography for `GET`, `HEAD`, `OPTIONS`, and `TRACE` (configurable).
- **Fetch Metadata & Origin Defense-in-Depth**: Validates `Sec-Fetch-Site`, `Origin`, and `Referer` against an `O(1)` `XxHash3_64` trusted-origin set or the request `Host` header before touching cryptography.
- **HKDF-HMAC-SHA256 Signed Tokens + BREACH XOR Masking**: Derives a domain-separated signing key via RFC 5869 HKDF-SHA256, signs tokens with precomputed-midstate HMAC-SHA256, supports 32-byte XOR masking against BREACH compression oracles, and verifies in constant time on stack buffers.
- **Double-Submit Cookie & Synchronizer Token**: Accepts tokens from configurable headers (`X-CSRF-Token`) or URL-encoded form bodies (`_csrf`), and optionally auto-issues `Set-Cookie` via `CsrfResponseHook`.
- **Cache-Line-Aligned Telemetry**: Lock-free `#[repr(align(128))]` atomic counters for `allowed_safe`, `allowed_token`, `allowed_exempt`, `blocked_missing`, `blocked_mismatch`, and `blocked_origin`.
- **Prebuilt Wire Rejection**: Emits prebuilt HTTP/1.1 `403` wire responses directly and falls back to structured `Context` framing on HTTP/2, HTTP/3, and `HEAD`.

## Hook Registration

- `CsrfRequestHook` — `#[hyperlane::request_middleware(-99)]`
- `CsrfResponseHook` — `#[hyperlane::response_middleware(-74)]`

## Quick Start

```rust,no_run
use hyperlane::*;
use hyperlane_plugin_csrf::*;

#[hyperlane(server: Server, config: ServerConfig)]
#[tokio::main]
async fn main() -> Result<(), Box<ServerError>> {
    let csrf_config: CsrfConfig = CsrfConfig::new(b"replace-with-32-byte-secret-key!")
        .with_trusted_origins(["https://app.example.com"])
        .with_exempt_prefixes(["/webhooks"]);
    let _: &CsrfPlugin = CsrfPlugin::init(csrf_config);

    config.set_address("127.0.0.1:3000");
    server.server_config(config);
    let control: ServerControlHook = server.run().await?;
    control.wait().await;
    Ok(())
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
