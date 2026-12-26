<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane Robots logo" height="100">

# hyperlane-plugin-robots

**Zero-Allocation Hot-Path RFC 9309 Robots Exclusion Protocol, AI Crawler Governance & `X-Robots-Tag` Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-robots)](https://crates.io/crates/hyperlane-plugin-robots)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-robots?style=flat-square)](https://docs.rs/hyperlane-plugin-robots)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Catalog](../README.md) · [Workspace Overview](../../README.md)

</div>

---

## Overview

`hyperlane-plugin-robots` compiles RFC 9309 `/robots.txt` policies, built-in AI crawler governance presets, host-specific overrides, `X-Robots-Tag` response policies, and optional active crawler enforcement into immutable zero-allocation hot-path data structures for Hyperlane.

## Key Capabilities

- **Frozen Pre-Serialized `/robots.txt` Engine**: Compiles `User-agent`, `Allow`, `Disallow`, `Crawl-delay`, `Sitemap`, and `Host` directives plus host-specific overrides into pre-serialized HTTP/1.1 `200 OK` (`GET` & `HEAD`) and `304 Not Modified` wire buffers with deterministic `XxHash3_64` strong `ETag` and `Cache-Control` headers, plus structured fallback for HTTP/2, HTTP/3, and HTTP/1.0.
- **Built-In AI Crawler Governance Presets**: One-line presets (`RobotsAiPreset::BlockAllAiCrawlers`, `RobotsAiPreset::BlockTrainingCrawlers`, `RobotsAiPreset::AllowAll`) covering `GPTBot`, `ChatGPT-User`, `OAI-SearchBot`, `ClaudeBot`, `Claude-Web`, `anthropic-ai`, `CCBot`, `Google-Extended`, `Bytespider`, `PerplexityBot`, `Applebot-Extended`, `Meta-ExternalAgent`, `Amazonbot`, `Diffbot`, and `cohere-ai`.
- **Compiled `X-Robots-Tag` Response Policy Engine**: Pre-formatted `Exact`, segment-bounded `Prefix`, and `Suffix` path rules emitting `noindex`, `nofollow`, `noarchive`, `nosnippet`, `noimageindex`, `noai`, `noimageai`, `none`, `all`, `max-snippet`, and `unavailable_after` directives with optional User-Agent-scoped targeting (`googlebot: noindex, noai`).
- **Optional Active Crawler Enforcement (`Enforce` / `Monitor`)**: 16-byte NEON/SSE2 (+ 8-byte SWAR) ASCII case-insensitive User-Agent token matching paired with an RFC 9309 longest-match (`*` wildcard and `$` anchor, `Allow` wins equal-length ties) rule evaluator emitting frozen `403 Forbidden` responses in `Enforce` mode or recording telemetry in `Monitor` mode.
- **Zero-Future Synchronous Fast Paths & Telemetry**: Runs `ServerHook::try_handle_sync` for both request (`-111`) and response (`-63`) hooks without allocating async futures, backed by 32-stripe `#[repr(align(128))]` cache-line-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_robots::*;

#[tokio::main]
async fn main() {
    let config: RobotsConfig = RobotsConfig::default()
        .with_ai_preset(RobotsAiPreset::BlockAllAiCrawlers)
        .with_group(
            RobotsGroup::new(["*"])
                .with_allow("/")
                .with_disallow("/admin")
                .with_disallow("/internal/"),
        )
        .with_sitemap("https://example.com/sitemap.xml")
        .with_tag_rule(RobotsTagRule::prefix(
            "/admin",
            [RobotsDirective::NoIndex, RobotsDirective::NoFollow],
        ))
        .with_enforce_crawlers(true);
    RobotsPlugin::init(config).expect("valid robots config");

    let mut server: Server = Server::default();
    let _: ServerControlHook = server.run().await.expect("server start");
}
```

## Hook Priority

- `RobotsRequestHook` — `#[request_middleware(-111)]`
- `RobotsResponseHook` — `#[response_middleware(-63)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
