<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-i18n logo" height="120">

# hyperlane-plugin-i18n

**Zero-Allocation RFC 4647 / BCP 47 Locale Negotiation & Internationalization Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-i18n)](https://crates.io/crates/hyperlane-plugin-i18n)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-i18n?style=flat-square)](https://docs.rs/hyperlane-plugin-i18n)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Ecosystem](../README.md) · [Workspace Overview](../../README.md)

</div>

---

## Overview

`hyperlane-plugin-i18n` is an opt-in request and response middleware plugin for [`hyperlane`](../../README.md) delivering RFC 4647 / BCP 47 locale negotiation, multi-source locale resolution, automatic `ltr`/`rtl` text direction detection, response header propagation, and zero-copy localized message catalog lookup.

## Features

- **16-Byte NEON/SSE2 (+ 8-Byte SWAR) `Accept-Language` Parser**: Parses RFC 9110 / RFC 4647 `Accept-Language` headers with fixed-point `u16` quality weights (`0..=1000`, zero floating-point math) and single-pass best-match selection across Exact -> Language-Script -> Language-Region -> Base-Language -> Default fallback.
- **Configurable Multi-Source Precedence**: Resolves client locale in customizable priority order across Query parameter (`?lang=`), Cookie (`lang=`), Custom Header (`x-lang`), `Accept-Language`, and Default locale.
- **Pre-Compiled `HashMapXxHash3_64` Locale Index & RTL Detection**: Compiles supported BCP-47 tags into exact, language-script, language-region, and base-language lookup maps with automatic `ltr`/`rtl` script and language direction detection.
- **Frozen Header Propagation & `Vary` Merging**: Propagates `X-Locale` and `X-Locale-Direction` request context headers and emits `Content-Language` plus deduplicated `Vary: Accept-Language` response headers.
- **Lightweight `I18nCatalog` Message Helper**: Zero-copy static localized string lookup with BCP-47 fallback chain resolution and `{name}` placeholder formatting.
- **Zero-Future Synchronous Fast Paths & Telemetry**: Runs `ServerHook::try_handle_sync` for both request (`-75`) and response (`-59`) hooks without allocating async futures, backed by 32-stripe `#[repr(align(128))]` cache-line-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_i18n::*;

#[tokio::main]
async fn main() {
    let config: I18nConfig = I18nConfig::default()
        .with_supported_locales(["en-US", "zh-Hans-CN", "ar-SA", "fr-FR"])
        .with_default_locale("en-US")
        .with_query_param("lang")
        .with_cookie_name("lang")
        .with_excluded_path("/healthz");
    I18nPlugin::init(config).expect("valid i18n config");

    let mut server: Server = Server::default();
    let _: ServerControlHook = server.run().await.expect("server start");
}
```

## Hook Priority

- `I18nRequestHook` — `#[request_middleware(-75)]`
- `I18nResponseHook` — `#[response_middleware(-59)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
