<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-api-version logo" height="120">

# hyperlane-plugin-api-version

**Zero-Allocation RFC 8594 Deprecation, Sunset & Multi-Strategy API Versioning Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-api-version)](https://crates.io/crates/hyperlane-plugin-api-version)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-api-version?style=flat-square)](https://docs.rs/hyperlane-plugin-api-version)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Ecosystem](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-api-version/latest/)

</div>

---

## Overview

`hyperlane-plugin-api-version` provides production-grade API version negotiation, lifecycle enforcement, and RFC 8594 `Deprecation` / `Sunset` / `Link` header injection for [`hyperlane`](../../README.md):

- **Multi-Strategy Version Extraction (Configurable Precedence)**: Extract API versions from URL path prefixes (`/v1/...`, `/api/v2/...` with optional path stripping), custom headers (`API-Version`, `X-API-Version`), RFC 9110 `Accept` vendor media types (`application/vnd.acme.v2+json`) or parameters (`; version=2`) accelerated by a 16-byte NEON/SSE2/SWAR scanner, query parameters (`?api-version=2`), and an optional default fallback version.
- **Compiled `HashMapXxHash3_64` Policy Table**: Maps canonical version identifiers and aliases to `Active`, `Deprecated { deprecation_ts, sunset_http_date, successor_link }`, or `Sunset { sunset_http_date, successor_link }` policies in `O(1)`.
- **Zero-Format RFC 8594 Response Headers**: Pre-formats frozen `Deprecation`, `Sunset`, `Link: <...>; rel="successor-version"`, `X-API-Version`, and merged `Vary` header values once at compile time.
- **Zero-Allocation Rejections & Request Propagation**: Writes frozen HTTP/1.1 `410 Gone` (sunset) and `400 Bad Request` / `406 Not Acceptable` (unsupported) wire frames with structured HTTP/2, HTTP/3, and `HEAD` fallback, while propagating `X-Resolved-API-Version` and a typed [`ResolvedApiVersion`] `Context` attribute.
- **Zero-Future Synchronous Fast Paths & Telemetry**: Implements `ServerHook::try_handle_sync` on both request and response hooks, supports `Enforce`/`Monitor` modes, route/method exemptions, and 32-stripe `#[repr(align(128))]` atomic telemetry.

## Middleware Priorities

- `ApiVersionRequestHook`: `#[request_middleware(-83)]` (runs after session/quota/auth middleware and before caching/dedup/route handlers).
- `ApiVersionResponseHook`: `#[response_middleware(-61)]` (runs after problem details and before idempotency/etag/compression/observability hooks).

## Installation

```sh
cargo add hyperlane-plugin-api-version
```

## Quick Start

```rust,no_run
use hyperlane_plugin_api_version::{
    ApiVersionConfig, ApiVersionMode, ApiVersionPlugin, ApiVersionPolicy, VersionLifecycle,
    VersionSource,
};

fn configure_api_versioning() {
    let config: ApiVersionConfig = ApiVersionConfig::default()
        .with_mode(ApiVersionMode::Enforce)
        .with_strategies(vec![
            VersionSource::PathPrefix,
            VersionSource::Header,
            VersionSource::AcceptMediaType,
            VersionSource::QueryParam,
        ])
        .with_vendor_prefix("application/vnd.acme.")
        .with_strip_version_prefix(true)
        .with_policy(
            ApiVersionPolicy::new("v1", VersionLifecycle::Deprecated {
                deprecation_ts: Some(1_735_689_600),
                sunset_http_date: Some("Wed, 31 Dec 2026 23:59:59 GMT".to_owned()),
                successor_link: Some("https://api.example.com/v2".to_owned()),
            })
            .with_alias("1"),
        )
        .with_policy(ApiVersionPolicy::new("v2", VersionLifecycle::Active).with_alias("2"))
        .with_default_version("v2");
    ApiVersionPlugin::init(config).expect("valid api version configuration");
}
```

## Verification

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-api-version --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-api-version --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
