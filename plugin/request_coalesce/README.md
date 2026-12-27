<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-request-coalesce logo" height="120">

# hyperlane-plugin-request-coalesce

**Zero-Overhead Singleflight Request Coalescing & Thundering-Herd Protection for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-request-coalesce)](https://crates.io/crates/hyperlane-plugin-request-coalesce)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-request-coalesce?style=flat-square)](https://docs.rs/hyperlane-plugin-request-coalesce)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Ecosystem](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-request-coalesce/latest/)

</div>

---

## Overview

`hyperlane-plugin-request-coalesce` protects origin services and expensive read endpoints from cache stampedes and thundering herds by collapsing concurrent identical safe HTTP requests (`GET`/`HEAD` by default) into a single upstream/handler execution ("leader") while duplicate arrivals ("followers") await and share the leader's response.

## Features

- **64-Shard Cache-Line-Aligned Singleflight Table**: `#[repr(align(128))]` sharded in-flight registry with `XxHash3_64` composite keys (`method` + `path` + optional sorted query + configurable `Vary` headers + optional tenant isolation header) and full byte-exact collision checks.
- **Zero-Future Synchronous Fast Paths**: `#[request_middleware(-165)]` and `#[response_middleware(-1)]` complete synchronously via `try_handle_sync` for disabled, bypassed, excluded, private, `monitor_only`, and unique leader requests.
- **Bounded Waiters, Keys, Body & Timeouts**: Enforces `max_waiters_per_key` (bypass or frozen HTTP/1.1 `503`/`429` wire-frame rejection with H2/H3 fallback), `max_inflight_keys`, `max_body_bytes`, `wait_timeout_ms`, and optional micro-TTL `share_window_ms`.
- **SIMD/SWAR Privacy & Cache-Control Gates**: Skips `Authorization`, `Cookie`, and `Cache-Control: no-cache`/`no-store` (16-byte ARM64 NEON, x86_64 SSE2, and 64-bit SWAR case-insensitive scanner), plus 256-bit first-byte prefix masks for excluded paths.
- **Error Isolation & RAII Panic Safety**: Configurable `CoalesceStatusPolicy` isolates `5xx` errors by default so failures never amplify across followers; RAII leader guards wake waiters immediately if a leader aborts or panics.
- **Observability & Enterprise Presets**: Emits `X-Coalesce-Status` (`leader|follower|bypass|timeout|overflow`) and `X-Coalesce-Waiters`, keep-alive `RequestCoalesceSummary` slot reuse, 5 enterprise presets (`cdn_origin_shield`, `api_read_heavy`, `strict_singleflight`, `micro_cache_burst`, `monitor_audit`), and 32-stripe atomic telemetry (`RequestCoalesceStats`).

## Installation

```toml
[dependencies]
hyperlane = "24"
hyperlane-plugin-request-coalesce = "24"
```

## Quick Start

```rust,ignore
use hyperlane::Server;
use hyperlane_plugin_request_coalesce::{RequestCoalesceConfig, RequestCoalescePlugin};

let config = RequestCoalesceConfig::cdn_origin_shield();
let _engine = RequestCoalescePlugin::init(config)?;
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
