<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-accept-language-redirect logo" height="120">

# hyperlane-plugin-accept-language-redirect

**Zero-Allocation RFC 9110 / BCP 47 `Accept-Language` Locale Negotiation & Localized Redirect Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-accept-language-redirect)](https://crates.io/crates/hyperlane-plugin-accept-language-redirect)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-accept-language-redirect?style=flat-square)](https://docs.rs/hyperlane-plugin-accept-language-redirect)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-accept-language-redirect/latest/)

</div>

---

## Overview

`hyperlane-plugin-accept-language-redirect` provides zero-allocation RFC 9110 §12.5.4 and BCP 47 `Accept-Language` weighted quality (`q=0.000..=1.000`) locale negotiation and automatic localized URL prefix or subdomain redirect middleware (`301`/`302`/`307`/`308`) with zero-future synchronous hot paths (`#[request_middleware(-179)]` and `#[response_middleware(-87)]`).

## Key Capabilities

- **Zero-Alloc NEON/SSE2/SWAR `Accept-Language` & BCP 47 Negotiation**: Parses weighted `Accept-Language` ranges using fixed-point `u16` (`0..=1000`) quality factors with zero floating-point arithmetic, supporting exact matches plus hierarchical script and primary subtag fallback (`zh-Hans-CN` -> `zh-Hans` -> `zh`, `en-GB` -> `en`), explicit `q=0` exclusions, and deterministic tie-breaking.
- **Explicit Override Precedence & Anti-Redirect-Loop Defense**: Honors explicit query-parameter (`?lang=de`) and cookie (`hl_lang=fr`) overrides ahead of `Accept-Language`, detects already-localized path prefixes (`/en/`, `/zh-hans/`) or subdomains (`fr.example.com`) to eliminate redirect loops, skips excluded API/static/bot-crawler paths via 256-bit first-byte prefilter masks, and preserves query strings safely without CRLF injection.
- **Frozen HTTP/1.1 Wire Frames, Response Stamping & Modes**: Supports `Redirect`, `RewriteHeaderOnly`, and `MonitorOnly` modes; stamps `Vary: Accept-Language, Cookie`, `Content-Language`, `X-Negotiated-Language`, and optional sticky `Set-Cookie` preferences; emits pre-frozen HTTP/1.1 `301`/`302`/`307`/`308` full and `HEAD` redirect wire frames with HTTP/2 and HTTP/3 fallback.
- **Enterprise Presets & Lock-Free Telemetry**: Includes five ready-to-use enterprise presets (`prefix_global_site`, `cookie_sticky_storefront`, `bot_safe_seo`, `header_only_api`, `monitor_audit`), keep-alive summary slot reuse, and 32-stripe cache-line-aligned atomic telemetry.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
