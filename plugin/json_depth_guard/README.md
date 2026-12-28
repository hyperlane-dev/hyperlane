<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-json-depth-guard logo" height="120">

# hyperlane-plugin-json-depth-guard

**Zero-DOM Streaming SIMD RFC 8259 JSON Depth, DoS & Duplicate-Key Guard for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-json-depth-guard)](https://crates.io/crates/hyperlane-plugin-json-depth-guard)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-json-depth-guard?style=flat-square)](https://docs.rs/hyperlane-plugin-json-depth-guard)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-json-depth-guard/latest/)

</div>

---

## Overview

`hyperlane-plugin-json-depth-guard` protects Hyperlane HTTP services against deeply nested JSON bombs, giant object/array fan-out payloads, oversized string literals, malformed RFC 8259 syntax/escape smuggling, and duplicate-key confusion attacks **before** downstream deserializers touch the payload.

## Architecture Highlights

- **Zero-DOM Single-Pass Stack Scanner**: Enforces `max_depth` (up to `256` levels inside a 32-byte `[u64; 4]` bitset container stack), `max_keys_per_object`, `max_total_keys`, `max_array_items`, `max_string_bytes`, `max_payload_bytes`, strict escape/control-char/number/literal validation, and optional duplicate-key rejection with zero heap allocation on the hot path.
- **SIMD + SWAR Acceleration**: Uses 16-byte ARM64 NEON and x86_64 SSE2 vector scanners (with portable 64-bit SWAR fallback) for string special bytes (`"`, `\`, `< 0x20`), JSON whitespace skipping, and `Content-Type` (`application/json`, `text/json`, and RFC 6838 `+json`) gating.
- **Stack-Allocated `XxHash3_64` Duplicate-Key Detection**: Detects duplicate keys (including escaped keys such as `\u0061` vs `a`) within each JSON object using a flat 256-entry stack arena with exact decoded verification.
- **Route Overrides, Monitor Mode & Telemetry Headers**: Supports exact and segment-bounded prefix overrides with 256-bit prefilter and 64-bit length masks, `monitor_only` dry-run mode, `X-Json-Guard-Depth` / `X-Json-Guard-Decision` response headers, and `JsonDepthGuardPlugin::bypass_request`.
- **Zero-Future Sync Hooks & Frozen Wire Frames**: Registers at `#[request_middleware(-184)]` and `#[response_middleware(-92)]` with keep-alive `Context` summary slot reuse, pre-frozen HTTP/1.1 `400`/`413`/`422` full and `HEAD` wire frames, 5 enterprise presets, and 32-stripe 128-byte-aligned atomic telemetry.

## Enterprise Presets

| Preset               | `max_depth` | `max_keys_per_object` | `max_total_keys` | `max_payload_bytes` | `reject_duplicate_keys` | `monitor_only` |
| :------------------- | :---------: | :-------------------: | :--------------: | :-----------------: | :---------------------: | :------------: |
| `StrictApi`          |    `16`     |         `128`         |      `1024`      |      `256 KiB`      |         `false`         |    `false`     |
| `GraphqlJsonPayload` |    `24`     |         `256`         |      `2048`      |      `512 KiB`      |         `true`          |    `false`     |
| `WebhookLenient`     |    `64`     |        `1024`         |     `16384`      |       `4 MiB`       |         `false`         |    `false`     |
| `PciZeroDupKeys`     |    `12`     |         `64`          |      `512`       |      `64 KiB`       |         `true`          |    `false`     |
| `MonitorAudit`       |    `16`     |         `128`         |      `1024`      |      `256 KiB`      |         `true`          |     `true`     |

## Quick Start

```rust
use hyperlane_plugin_json_depth_guard::{
    JsonDepthGuardConfig, JsonDepthGuardPlugin, JsonDepthGuardPreset, JsonDepthLimits,
    JsonDepthPathRule,
};

let config = JsonDepthGuardConfig::from_preset(JsonDepthGuardPreset::StrictApi)
    .with_emit_headers(true)
    .with_path_rule(
        JsonDepthPathRule::prefix("/webhooks")
            .with_limits(JsonDepthLimits::default().with_max_depth(64)),
    )
    .with_excluded_path("/healthz");

let _engine = JsonDepthGuardPlugin::init(config)?;
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
