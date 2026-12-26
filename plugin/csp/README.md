<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-csp logo" height="120">

# hyperlane-plugin-csp

**Zero-Allocation Content-Security-Policy (CSP Level 3) & Cryptographic Nonce Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-csp)](https://crates.io/crates/hyperlane-plugin-csp)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-csp?style=flat-square)](https://docs.rs/hyperlane-plugin-csp)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-csp/latest/)

</div>

---

## Overview

`hyperlane-plugin-csp` provides production-grade Content-Security-Policy (CSP Level 3) enforcement, per-request 128-bit cryptographic nonces, `'strict-dynamic'` support, `Reporting-Endpoints` header emission, and a built-in bounded CSP violation report collector for [`hyperlane`](../../README.md).

## Key Features

- **Precompiled Directive Templates**: Compiles `default-src`, `script-src`, `style-src`, `img-src`, `connect-src`, `font-src`, `frame-ancestors`, `base-uri`, `form-action`, `upgrade-insecure-requests`, `'strict-dynamic'`, `report-to`, `report-uri`, and custom directives once at startup.
- **Zero-Allocation 128-Bit Cryptographic Nonces**: Thread-local RFC 8439 ChaCha20 CSPRNG seeded from OS entropy (`ring::rand::SystemRandom`) generates stack-allocated 24-byte Base64URL nonces (`CspNonce`) stored in `Context` (`csp_nonce`) and spliced into pre-split `script-src` / `style-src` templates in a single exact-capacity pass.
- **Reporting-Endpoints & Built-In Violation Collector**: Emits pre-formatted `Reporting-Endpoints` headers and optionally handles `POST` submissions (`application/csp-report`, `application/reports+json`, `application/json`) with bounded payload guards (`204`/`400`/`413`/`415`) and pluggable callbacks.
- **Path-Prefix Policy Overrides & Content-Type Filtering**: Supports longest-prefix segment-bounded `CspRouteRule` overrides, `All` / `HtmlOnly` / `DocumentsAndScripts` `Content-Type` filters, `Enforce` / `ReportOnly` / `Monitor` modes, dual primary + report-only policies, and `skip_if_present`.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Both `CspRequestHook` (`#[request_middleware(-81)]`) and `CspResponseHook` (`#[response_middleware(-51)]`) execute via `ServerHook::try_handle_sync` with 32 cache-line-aligned atomic telemetry stripes (`applied`, `report_only_applied`, `nonces_generated`, `violations_received`, `skipped`, `overridden`).

## Middleware Priorities

- `CspRequestHook`: `#[request_middleware(-81)]`
- `CspResponseHook`: `#[response_middleware(-51)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
