# hyperlane-plugin-x-robots-tag

Zero-allocation hot-path enterprise `X-Robots-Tag` search engine and AI crawler control middleware for Hyperlane.

## Features

- **Pre-Compiled Structured Directives**: Supports `noindex`, `nofollow`, `noarchive`, `nosnippet`, `noimageindex`, `notranslate`, `none`, `all`, `max-snippet:N`, `max-image-preview:(none|standard|large)`, `max-video-preview:N`, and `unavailable_after:<date>`, plus bot-targeted multi-header directives (`googlebot`, `gptbot`, `claudebot`, `ccbot`, `google-extended`, `anthropic-ai`, `bytespider`) emitted as separate `X-Robots-Tag` headers or a single comma-joined frozen payload.
- **Request-Phase Rule Resolution**: Combines segment-bounded `XRobotsTagPathRule` overrides (longest-prefix first with 256-bit first-byte prefilter mask), case-insensitive `XRobotsTagExtensionRule` suffix matchers (for example `.pdf` or `.docx` with 256-bit last-byte prefilter mask), `excluded_paths`/`excluded_prefixes`, and `Host` staging-domain wildcard matchers (for example `*.staging.*` and `*.preview.*`).
- **Response-Phase Zero-Allocation Stamping**: Supports status-code filtering (`All`, `SuccessAndRedirect`, `SuccessOnly`, `NonError`), `overwrite_existing` with single-pass small-map (`<= 16`) header checks, optional `X-Robots-Rule` diagnostic headers, keep-alive `Context` slot reuse, zero-future `try_handle_sync` hooks at priorities `-149` / `-17`, and 32-stripe 128-byte-aligned atomic telemetry.
- **Curated Enterprise Presets**: `NoIndexAll`, `BlockAiCrawlers`, `StagingLockdown`, `StrictPrivateApi`, and `Disabled`.

## Quick Start

```rust
use hyperlane_plugin_x_robots_tag::{
    XRobotsBotRule, XRobotsDirective, XRobotsTagConfig, XRobotsTagExtensionRule,
    XRobotsTagPathRule, XRobotsTagPlugin, XRobotsTagPolicy, XRobotsTagPreset,
};

let config = XRobotsTagConfig::from_preset(XRobotsTagPreset::BlockAiCrawlers)
    .with_staging_host_pattern("*.staging.*")
    .with_path_rule(
        XRobotsTagPathRule::new("/admin")
            .with_name("admin-lockdown")
            .with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::NoIndex,
                XRobotsDirective::NoFollow,
            ])),
    )
    .with_extension_rule(
        XRobotsTagExtensionRule::new(".pdf")
            .with_name("pdf-noarchive")
            .with_policy(
                XRobotsTagPolicy::new(vec![XRobotsDirective::NoArchive])
                    .with_bot_rule(XRobotsBotRule::new("googlebot", vec![XRobotsDirective::NoSnippet])),
            ),
    );
let _engine = XRobotsTagPlugin::init(config).expect("valid x-robots-tag config");
```
