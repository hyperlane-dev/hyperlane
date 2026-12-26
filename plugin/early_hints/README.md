<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-early-hints logo" height="120">

# hyperlane-plugin-early-hints

**Zero-Allocation HTTP `103 Early Hints` (RFC 8297) & RFC 8288 Link Preload Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-early-hints)](https://crates.io/crates/hyperlane-plugin-early-hints)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-early-hints?style=flat-square)](https://docs.rs/hyperlane-plugin-early-hints)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-early-hints/latest/)

</div>

---

## Overview

`hyperlane-plugin-early-hints` provides a production-grade, zero-allocation hot-path HTTP `103 Early Hints` (RFC 8297) and RFC 8288 `Link` preload engine for [`hyperlane`](../../README.md):

- **Pre-Compiled Route & Prefix Trie Matcher**: `O(1)` `HashMapXxHash3_64` exact-path lookup paired with a segment-bounded prefix trie mapping routes to pre-serialized frozen HTTP/1.1 `103 Early Hints\r\nLink: ...\r\n\r\n` wire bytes and structured `Link` header values for HTTP/2, HTTP/3, and final-response injection.
- **Strict RFC 8288 Link Builder with SIMD/SWAR Validation**: Type-safe builder for `rel=preload`, `rel=preconnect`, `rel=modulepreload`, and `rel=dns-prefetch` supporting `as`, `crossorigin`, `fetchpriority`, `nopush`, `type`, `imagesrcset`, and `imagesizes`, validated at compile time with 16-byte NEON/SSE2 (8-byte SWAR fallback) header-injection (`\r`/`\n`/CTL) scans.
- **Smart Client-Capability & Request Gating**: Restricts `103 Early Hints` to `GET`/`HEAD` requests, enforces RFC 8297 HTTP/1.0 exclusion, checks `Accept: text/html`, `Sec-Fetch-Dest: document`, skips XHR (`X-Requested-With: XMLHttpRequest`) and automated bot user agents, and prevents duplicate emission per request via a fast bitmask attribute.
- **Zero-Future Synchronous Fast Path & Dual Modes**: Skipped, monitor-mode, and non-HTTP/1.1 requests complete synchronously in `try_handle_sync` with zero future allocation. Supports `Enabled` and `Monitor` modes plus optional `2xx` `Link` response header injection.
- **32-Stripe Cache-Line-Isolated Telemetry**: Lock-free `#[repr(align(128))]` atomic counters for `emitted`, `skipped_method`, `skipped_route`, `skipped_filter`, `links_total`, and `response_links_injected`.
- **Hook Priorities**: `EarlyHintsRequestHook` runs at `-71` and `EarlyHintsResponseHook` runs at `-56`. Uninitialized hooks remain completely transparent (`Status::Continue`).

## Installation

```toml
[dependencies]
hyperlane = "24.11.0"
hyperlane-plugin-early-hints = "24.11.0"
```

## Quick Start

```rust
use hyperlane_plugin_early_hints::{
    EarlyHintLink, EarlyHintsAs, EarlyHintsConfig, EarlyHintsCrossOrigin,
    EarlyHintsFetchPriority, EarlyHintsPlugin, EarlyHintsRule,
};

fn configure_early_hints() {
    let config: EarlyHintsConfig = EarlyHintsConfig::default()
        .with_exact_rule(
            EarlyHintsRule::for_path("/")
                .with_link(
                    EarlyHintLink::preload("/static/app.css", EarlyHintsAs::Style)
                        .with_fetchpriority(EarlyHintsFetchPriority::High),
                )
                .with_link(
                    EarlyHintLink::preload("/static/inter.woff2", EarlyHintsAs::Font)
                        .with_crossorigin(EarlyHintsCrossOrigin::Anonymous),
                )
                .with_link(EarlyHintLink::preconnect("https://cdn.example.com")),
        )
        .with_prefix_rule(
            EarlyHintsRule::for_path("/docs")
                .with_link(EarlyHintLink::modulepreload("/static/docs.mjs")),
        )
        .with_inject_response_link(true);
    EarlyHintsPlugin::init(config).expect("valid early hints configuration");
}
```

## Verification

```sh
cargo clippy --locked -p hyperlane-plugin-early-hints --all-features --all-targets -- -D warnings
cargo test --locked -p hyperlane-plugin-early-hints --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
