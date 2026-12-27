<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-response-mask logo" height="120">

# hyperlane-plugin-response-mask

**Zero-Overhead SIMD PII, PCI-DSS & Secret Response Body and Header Redaction Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-response-mask)](https://crates.io/crates/hyperlane-plugin-response-mask)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-response-mask?style=flat-square)](https://docs.rs/hyperlane-plugin-response-mask)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-response-mask/latest/)

</div>

---

## Overview

`hyperlane-plugin-response-mask` provides enterprise, zero-overhead PII, PCI-DSS, and secret redaction for outgoing HTTP response bodies and headers in [`hyperlane`](../../README.md) servers. It uses a 16-byte ARM64 NEON / x86_64 SSE2+SSSE3 / 64-bit SWAR trigger prefilter to guarantee zero-copy, zero-allocation pass-through on clean responses while catching and masking sensitive data in a single linear pass.

### Highlights

- **SIMD & SWAR Zero-Copy Prefilter**: Scans response payloads at 16 bytes per cycle using ARM64 NEON or x86_64 SSE2/SSSE3 (with 64-bit SWAR fallback) for detector trigger bytes (`0`..`9`, `@`, `e`, `"`). Clean payloads pass through untouched with zero heap allocations.
- **Enterprise PII, PCI-DSS & Secret Detectors**:
  - **Credit Card PAN (PCI-DSS)**: 13–19 digit sequences with optional spaces or dashes verified by exact ISO/IEC 7812 Luhn check-digit validation, preserving optional last-4 digits (`****-****-****-1234`).
  - **Social Security Numbers (SSN)**: Boundary-checked `XXX-XX-XXXX` patterns with area/group/serial validity rules and optional last-4 preservation (`***-**-6789`).
  - **Email Addresses**: Masks local parts while preserving domain structure (`j***@example.com`).
  - **JWT Bearer Tokens**: Scrubs three-segment `eyJ...eyJ...` compact JWS tokens to `[REDACTED_JWT]`.
  - **Sensitive JSON Fields**: Single-pass JSON key-value scanner with 256-bit first-byte and 64-bit length prefilters redacting `password`, `secret`, `api_key`, `token`, `authorization`, and custom field names.
- **Response Header Redaction & MIME/Compression Gating**: Redacts or strips sensitive response headers (`Set-Cookie`, `X-Api-Key`, `Authorization`, custom names), restricts body scanning to configured textual/structured MIME types, skips compressed payloads (`Content-Encoding` != `identity`), and enforces `max_scan_bytes` DoS caps.
- **Zero-Future Sync Hooks & Telemetry**: Registers `ResponseMaskRequestHook` (`#[request_middleware(-161)]`) and `ResponseMaskResponseHook` (`#[response_middleware(-5)]`) with zero-future `try_handle_sync` fast paths, segment-bounded `excluded_paths` / `excluded_prefixes` with 256-bit prefilter masks, keep-alive `ResponseMaskSummary` slot reuse, `monitor_only` audit mode, optional `X-Response-Mask-Redactions` header, 5 enterprise presets, and 32-stripe `#[repr(align(128))]` atomic `ResponseMaskStats`.

## Installation

```toml
[dependencies]
hyperlane = "24.95.0"
hyperlane-plugin-response-mask = "24.95.0"
```

## Quick Start

```rust
use hyperlane::{Server, ServerConfig};
use hyperlane_plugin_response_mask::{
    ResponseMaskConfig, ResponseMaskPlugin, ResponseMaskPreset,
    ResponseMaskRequestHook, ResponseMaskResponseHook,
};

async fn run() {
    let mut config = ResponseMaskConfig::from_preset(ResponseMaskPreset::FullCompliance);
    config
        .add_excluded_prefix("/metrics")
        .add_sensitive_json_field("ssn_number");

    let _engine = ResponseMaskPlugin::init(config).unwrap();

    let mut server = Server::default();
    server
        .server_config(ServerConfig::default())
        .request_middleware::<ResponseMaskRequestHook>()
        .response_middleware::<ResponseMaskResponseHook>();
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
