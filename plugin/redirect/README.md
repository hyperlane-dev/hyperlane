<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-redirect logo" height="120">

# hyperlane-plugin-redirect

**Zero-Allocation URL Redirect, Canonicalization & Scheme/Host/Slash Normalization Plugin for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-redirect)](https://crates.io/crates/hyperlane-plugin-redirect)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-redirect?style=flat-square)](https://docs.rs/hyperlane-plugin-redirect)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Ecosystem](../README.md) · [Workspace Overview](../../README.md)

</div>

---

## Overview

`hyperlane-plugin-redirect` is an opt-in request middleware plugin for [`hyperlane`](../../README.md) delivering high-throughput URL redirection, HTTPS upgrades, WWW/apex/fixed host canonicalization, and trailing-slash normalization on a zero-allocation hot path.

## Features

- **`O(1)` Exact Tables & Segment-Bounded Prefix Trie**: Compiles global and host-scoped exact rules into `HashMapXxHash3_64` tables and prefix rules into a flat arena trie with longest-prefix segment-boundary matching.
- **Pre-Serialized Frozen HTTP/1.1 Wire Responses**: Static exact rules emit frozen HTTP/1.1 `301`/`302`/`307`/`308` wire buffers directly onto the transport stream with zero heap allocation, with automatic structured response fallback for HTTP/2, HTTP/3, HTTP/1.0, and `HEAD`.
- **Single-Hop Canonicalization**: Combines HTTPS upgrade (`X-Forwarded-Proto` and RFC 7239 `Forwarded` aware), WWW/apex/fixed host canonicalization (`example.com` <-> `www.example.com`), trailing-slash normalization (`Strip` / `Enforce`), and single-pass query-string preservation into one redirect hop.
- **Open-Redirect & Injection Defense**: Enforces strict target URL validation (blocking protocol-relative `//`, backslash `/\`, userinfo `@`, non-HTTP schemes, and non-allowlisted external hosts), 16-byte NEON/SSE2 / 8-byte SWAR CRLF/CTL rejection, compile-time cycle/depth checking, and runtime self-redirect / `X-Redirect-Hops` loop prevention.
- **Zero-Future Synchronous Fast Path & Telemetry**: Runs `ServerHook::try_handle_sync` at priority `-97` without allocating async futures on pass-through, excluded, or `Monitor`-mode requests, backed by 32-stripe `#[repr(align(128))]` cache-line-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_redirect::*;

#[tokio::main]
async fn main() {
    let config: RedirectConfig = RedirectConfig::default()
        .with_force_https(true)
        .with_host_canonicalization(HostCanonicalization::ForceApex)
        .with_trailing_slash(TrailingSlashPolicy::Strip)
        .with_exact_rule(RedirectRule::moved_permanently("/legacy", "/v2"))
        .with_prefix_rule(RedirectRule::permanent("/docs/v1", "/docs/v2"))
        .with_excluded_path("/healthz");
    RedirectPlugin::init(config).expect("valid redirect config");

    let mut server: Server = Server::default();
    let _: ServerControlHook = server.run().await.expect("server start");
}
```

## Hook Priority

- `RedirectRequestHook` — `#[request_middleware(-97)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
