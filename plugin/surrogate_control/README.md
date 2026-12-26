<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-surrogate-control logo" height="120">

# hyperlane-plugin-surrogate-control

**Zero-Allocation W3C Surrogate-Control, Surrogate-Key & RFC 9213 CDN-Cache-Control Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-surrogate-control)](https://crates.io/crates/hyperlane-plugin-surrogate-control)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-surrogate-control?style=flat-square)](https://docs.rs/hyperlane-plugin-surrogate-control)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-surrogate-control/latest/)

</div>

---

## Overview

`hyperlane-plugin-surrogate-control` provides enterprise CDN and reverse-proxy edge-caching middleware for [`hyperlane`](../../README.md), implementing W3C Edge Architecture (`Surrogate-Capability` / `Surrogate-Control`), Fastly and Varnish `Surrogate-Key` / `Cache-Tag` invalidation tags, and RFC 9213 `CDN-Cache-Control` with independent browser `Cache-Control` overrides.

## Key Features

- **Incoming `Surrogate-Capability` Parsing**: Scans and parses incoming `Surrogate-Capability` request headers (e.g. `cdn="Surrogate/1.0 ESI/1.0"`) with 16-byte NEON/SSE2 (+ 8-byte SWAR) token sanitization and stores `SurrogateCapabilities` in request `Context` attributes so upstream handlers know edge proxy capabilities.
- **Precompiled Frozen Headers & CDN/Browser TTL Split**: Compiles `Surrogate-Control` (`max-age`, `stale-while-revalidate`, `stale-if-error`, `no-store`, `no-store-remote`, `content="ESI/1.0"`), RFC 9213 `CDN-Cache-Control`, and separate browser `Cache-Control` headers once at startup with `Private`, `EdgeOnly`, `StaleEdge`, and `NoStore` presets.
- **`Surrogate-Key` & `Cache-Tag` Sanitization and Deduplication**: Validates, sanitizes, and deduplicates static and dynamic per-request cache invalidation tags using 16-byte NEON/SSE2 (+ 8-byte SWAR) scanning, emitting space-separated `Surrogate-Key` and optional comma-separated `Cache-Tag`.
- **Longest-Prefix Segment-Bounded Path Rules & Edge Stripping**: Evaluates compiled `SurrogatePathRule` overrides in descending prefix length order, supports `skip_if_present`, `only_cacheable_status` (`200`, `203`, `204`, `206`, `300`, `301`, `404`, `410`), and `strip_downstream_headers` mode when acting as a browser-facing edge proxy.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Both `SurrogateControlRequestHook` (`#[request_middleware(-68)]`) and `SurrogateControlResponseHook` (`#[response_middleware(-46)]`) run via `ServerHook::try_handle_sync` with 32 cache-line-aligned atomic telemetry stripes (`total_requests`, `capability_parsed`, `surrogate_control_injected`, `surrogate_key_injected`, `cdn_cache_control_injected`, `browser_cache_control_injected`, `skipped_status`, `stripped_headers`).

## Middleware Priorities

- `SurrogateControlRequestHook`: `#[request_middleware(-68)]`
- `SurrogateControlResponseHook`: `#[response_middleware(-46)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
