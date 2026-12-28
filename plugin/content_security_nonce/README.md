<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-content-security-nonce logo" height="120">

# hyperlane-plugin-content-security-nonce

**Zero-Overhead Cryptographic CSP Nonce Generator, Header Injector & Streaming HTML Auto-Nonce Stamper for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-content-security-nonce)](https://crates.io/crates/hyperlane-plugin-content-security-nonce)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-content-security-nonce?style=flat-square)](https://docs.rs/hyperlane-plugin-content-security-nonce)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Ecosystem](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-content-security-nonce/latest/)

</div>

---

## Overview

`hyperlane-plugin-content-security-nonce` generates cryptographically strong per-request Content-Security-Policy (CSP Level 3) nonces, attaches them to Hyperlane `Context` attributes for downstream handlers, injects precompiled `Content-Security-Policy` or `Content-Security-Policy-Report-Only` headers, and optionally rewrites HTML response bodies in a single streaming pass to replace nonce placeholders (such as `{{CSP_NONCE}}`) or automatically stamp `nonce="..."` onto `<script>` and `<style>` tags.

## Features

- **CSPRNG-Seeded ChaCha20/SplitMix64 Nonces**: Thread-local RFC 8439 ChaCha20 generator seeded from OS entropy (`ring::rand::SystemRandom`) with SplitMix64 domain hardening, supporting 128-bit (`24B`), 192-bit (`32B`), and 256-bit (`44B`) Base64URL nonces.
- **SIMD & SWAR Stack Base64URL Encoding**: ARM64 NEON (`vqtbl4q_u8`), compile-time x86_64 SSSE3 (`_mm_shuffle_epi8`), and portable SWAR/LUT encoders write directly into stack buffers with zero heap allocation.
- **Pre-Frozen CSP Policy Splicing**: Compiles `script-src 'nonce-...' 'strict-dynamic'`, `style-src 'nonce-...'`, `report-to`, `report-uri`, `Reporting-Endpoints`, and custom directives into frozen static segments spliced in one pass.
- **Streaming HTML Placeholder & Tag Auto-Nonce Stamper**: SIMD `Content-Type: text/html` gating, `Content-Encoding` compression skip, configurable `max_html_body_bytes` cap, fast SIMD placeholder replacement, and streaming `<script>`/`<style>` tag `nonce="..."` injection skipping existing `nonce` attributes and HTML comments.
- **Zero-Future Synchronous Hot Path**: `#[request_middleware(-180)]` and `#[response_middleware(-88)]` run synchronously via `try_handle_sync` with keep-alive `Context` slot reuse, segment-bounded path rules and exclusions with 256-bit prefilters, `Enforce`/`ReportOnly`/`MonitorOnly` modes, five enterprise presets, and 32-stripe cache-line-aligned atomic telemetry.

## Installation

```toml
[dependencies]
hyperlane = "24"
hyperlane-plugin-content-security-nonce = "24"
```

## Quick Start

```rust,ignore
use hyperlane_plugin_content_security_nonce::{
    ContentSecurityNonceConfig, ContentSecurityNoncePlugin,
};

let config = ContentSecurityNonceConfig::ssr_html_rewrite();
let _engine = ContentSecurityNoncePlugin::init(config)?;
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
