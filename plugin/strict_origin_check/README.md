<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-strict-origin-check logo" height="120">

# hyperlane-plugin-strict-origin-check

**Zero-Allocation Modern Cross-Origin & CSRF Origin Verification Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-strict-origin-check)](https://crates.io/crates/hyperlane-plugin-strict-origin-check)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-strict-origin-check?style=flat-square)](https://docs.rs/hyperlane-plugin-strict-origin-check)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-strict-origin-check/latest/)

</div>

---

## Overview

`hyperlane-plugin-strict-origin-check` enforces modern browser origin verification on state-changing HTTP requests (`POST`, `PUT`, `PATCH`, `DELETE` by default) for [`hyperlane`](../../README.md) servers, combining `Sec-Fetch-Site`, `Origin`, and fallback `Referer` checks against dynamic same-origin `Host` (`X-Forwarded-Host` + `X-Forwarded-Proto` when trusted) and explicit exact or wildcard subdomain allowlists.

### Highlights

- **Single-Pass Header Extraction**: Scans `Sec-Fetch-Site`, `Origin`, `Referer`, `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, and `Cookie` in one pass with linear scan for `len <= 16` and 16-byte NEON/SSE2 ASCII case-insensitive matching.
- **Default-Port & Origin Normalization**: Strips default `:80` (`http`) and `:443` (`https`) ports on stack-allocated `MaybeUninit` buffers with zero heap allocation.
- **Trusted Origin Allowlists**: Flat linear exact table + 64-bit length prefilter mask (`u64`) for small lists, `HashSet` fallback for large lists, and wildcard subdomain rules (`https://*.example.com`).
- **Frozen Rejection Wire Frames**: Prebuilds HTTP/1.1 `403 Forbidden` wire frames (full and `HEAD`) with automatic HTTP/2 and HTTP/3 fallback.
- **Zero-Future Hot Path & Telemetry**: Registers `#[request_middleware(-155)]` and `#[response_middleware(-11)]` with `try_handle_sync`, keep-alive `StrictOriginCheckSummary` slot reuse, `Vary: Origin, Sec-Fetch-Site` merging, 5 enterprise presets, and 32-stripe cache-line-aligned atomic metrics.

## Installation

```toml
[dependencies]
hyperlane = "24.89.0"
hyperlane-plugin-strict-origin-check = "24.89.0"
```

## Quick Start

```rust
use hyperlane::{Server, ServerConfig};
use hyperlane_plugin_strict_origin_check::{
    StrictOriginCheckConfig, StrictOriginCheckPlugin, StrictOriginCheckPreset,
    StrictOriginCheckRequestHook, StrictOriginCheckResponseHook,
};

async fn run() {
    let mut config = StrictOriginCheckConfig::from_preset(
        StrictOriginCheckPreset::SameSiteWithTrustedOrigins,
    );
    config
        .add_trusted_origin("https://app.example.com")
        .add_trusted_origin("https://*.partner.example.com")
        .add_excluded_prefix("/webhooks");

    let _engine = StrictOriginCheckPlugin::init(config).unwrap();

    let mut server = Server::default();
    server
        .server_config(ServerConfig::default())
        .request_middleware::<StrictOriginCheckRequestHook>()
        .response_middleware::<StrictOriginCheckResponseHook>();
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
