<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-content-negotiation logo" height="120">

# hyperlane-plugin-content-negotiation

**Zero-Allocation RFC 9110 Proactive Content Negotiation Engine for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-content-negotiation)](https://crates.io/crates/hyperlane-plugin-content-negotiation)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-content-negotiation?style=flat-square)](https://docs.rs/hyperlane-plugin-content-negotiation)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-content-negotiation/latest/)

</div>

---

## Overview

`hyperlane-plugin-content-negotiation` provides a production-grade, zero-allocation hot-path RFC 9110 proactive content negotiation middleware for [`hyperlane`](../../README.md):

- **All Four RFC 9110 Dimensions**: Pre-compiled negotiation profiles for **Media Types (`Accept`)**, **Languages (`Accept-Language` with BCP-47 prefix/wildcard matching)**, **Encodings (`Accept-Encoding`)**, and **Charsets (`Accept-Charset`)**.
- **Fixed-Point `u16` Quality Factors (`0..=1000`)**: Deterministic RFC 9110 §12.4.2 q-value parsing with zero floating-point rounding or NaN edge cases, plus exact specificity tie-breaking (`type/subtype > type/* > */*`, BCP-47 subtag depth, and server preference order).
- **16-Byte SIMD/SWAR Header Scanner**: Zero-allocation stack-only header tokenization using NEON (`aarch64`), SSE2 (`x86_64`), and 8-byte SWAR fallback for `,` and `;` delimiter scanning.
- **Bitmask-Merged `Vary` Generation**: Pre-computed `Vary` header values merged without duplicates across `Accept`, `Accept-Language`, `Accept-Encoding`, and `Accept-Charset`.
- **Three Modes & Prebuilt `406` Wire Responses**: Supports `Enforce` (`406 Not Acceptable` with frozen HTTP/1.1 wire bytes and H2/H3/`HEAD` fallback), `FallbackDefault`, and `Monitor` modes with `O(1)` exact and segment-bounded prefix route matching plus HTTP method bitmask scoping.
- **Zero-Future Synchronous Fast Path & 32-Stripe Telemetry**: Runs synchronously via `try_handle_sync` on the fast path, injects `NegotiationResult` into `Context` for downstream handlers, and records lock-free `#[repr(align(128))]` 32-stripe atomic telemetry.
- **Hook Priorities**: `ContentNegotiationRequestHook` runs at `-73` and `ContentNegotiationResponseHook` runs at `-57`. Uninitialized hooks remain completely transparent (`Status::Continue`).

## Installation

```toml
[dependencies]
hyperlane = "24.12.0"
hyperlane-plugin-content-negotiation = "24.12.0"
```

## Quick Start

```rust
use hyperlane_plugin_content_negotiation::{
    ContentNegotiationConfig, ContentNegotiationPlugin, NegotiationMode, NegotiationProfile,
};

fn configure_negotiation() {
    let profile: NegotiationProfile = NegotiationProfile::for_path("/api")
        .with_media_types(["application/json", "application/xml"])
        .with_languages(["en-US", "en", "zh-CN"])
        .with_encodings(["br", "gzip", "identity"])
        .with_charsets(["utf-8"]);
    let config: ContentNegotiationConfig = ContentNegotiationConfig::default()
        .with_mode(NegotiationMode::Enforce)
        .with_prefix_profile(profile);
    ContentNegotiationPlugin::init(config).expect("valid negotiation configuration");
}
```

## Verification

```sh
cargo clippy --locked -p hyperlane-plugin-content-negotiation --all-features --all-targets -- -D warnings
cargo test --locked -p hyperlane-plugin-content-negotiation --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
