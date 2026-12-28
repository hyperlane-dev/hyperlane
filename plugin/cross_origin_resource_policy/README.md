<div align="center">

# hyperlane-plugin-cross-origin-resource-policy

**Zero-Allocation Fetch/WHATWG `Cross-Origin-Resource-Policy` (`same-origin` · `same-site` · `cross-origin`) Enterprise Security Middleware**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-cross-origin-resource-policy)](https://crates.io/crates/hyperlane-plugin-cross-origin-resource-policy)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-cross-origin-resource-policy?style=flat-square)](https://docs.rs/hyperlane-plugin-cross-origin-resource-policy)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-cross-origin-resource-policy` is an official opt-in Fetch/WHATWG Cross-Origin-Resource-Policy (CORP) enforcement and header middleware plugin for [`hyperlane`](../../README.md). It defends responses against Spectre-class cross-origin side-channel leaks and unauthorized cross-origin resource embedding by combining server-side `Sec-Fetch-Site` / `Origin` / `Referer` / `Host` / `Sec-Fetch-Mode` / `Sec-Fetch-Dest` enforcement with deterministic `Cross-Origin-Resource-Policy` and `Vary: Origin, Sec-Fetch-Site` response header emission.

## Hook Priorities

- `CrossOriginResourcePolicyRequestHook`: `#[request_middleware(-181)]`
- `CrossOriginResourcePolicyResponseHook`: `#[response_middleware(-89)]`

Both hooks remain transparent (`Status::Continue`) with zero side effects until `CorpPlugin::init(...)` is called.

## Features

- **Full Fetch/WHATWG CORP Policy Matrix**: Supports `same-origin`, `same-site`, and `cross-origin` directives with strict `Sec-Fetch-Site` validation and `Origin` / `Referer` vs `Host` fallback (including registrable-site eTLD+1 matching and opaque `null` origin detection).
- **Optional `Sec-Fetch-Mode` & `Sec-Fetch-Dest` Enforcement**: Optionally restricts enforcement to `no-cors` fetches or blocks specific fetch modes and destinations (`script`, `image`, `iframe`, `embed`, `object`, etc.).
- **Segment-Bounded Path Overrides & Exclusions**: Supports exact and segment-bounded prefix overrides (`CorpPathRule`) accelerated by 256-bit first-byte prefilter masks and 64-bit length masks, plus exact/prefix exclusions.
- **Trusted Origin & Site Allowlists**: Allows verified partner origins (`https://partner.example.com`) and trusted registrable sites (`partner.example.com` and subdomains) without weakening the global policy.
- **Monitor-Only Audit Mode**: Records policy violations in `CorpSummary` and atomic telemetry while allowing traffic through for safe staged rollouts.
- **`Vary: Origin, Sec-Fetch-Site` Management**: Merges `Origin` and `Sec-Fetch-Site` tokens into existing `Vary` headers without duplication while respecting `Vary: *`.
- **SIMD / SWAR Zero-Allocation Hot Path**: Uses ARM64 NEON, compile-time x86_64 SSE2/SSSE3, and 8-byte SWAR ASCII case-insensitive scanners, keep-alive `Context` slot reuse, frozen HTTP/1.1 `403`/`400` full and `HEAD` wire frames, zero-future `try_handle_sync` hooks, and 32-stripe 128-byte cache-line-aligned atomic telemetry.
- **5 Enterprise Presets**: `strict_same_origin`, `same_site_assets`, `public_cdn_cross_origin`, `api_isolated`, and `monitor_audit`.

## Quick Start

```rust
use hyperlane_plugin_cross_origin_resource_policy::{
    CorpConfig, CorpDirective, CorpPathRule, CorpPlugin,
};

let config: CorpConfig = CorpConfig::strict_same_origin()
    .with_path_rule(CorpPathRule::prefix("/public", CorpDirective::CrossOrigin))
    .with_trusted_origin("https://partner.example.com");
let _engine = CorpPlugin::init(config).expect("valid CORP config");
```

## License

Licensed under the [MIT License](../../LICENSE).
