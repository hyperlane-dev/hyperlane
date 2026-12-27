<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-sse-backpressure logo" height="120">

# hyperlane-plugin-sse-backpressure

**Zero-Overhead SSE Stream Admission, Slow-Consumer Backpressure & Queue-Watermark Governor for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-sse-backpressure)](https://crates.io/crates/hyperlane-plugin-sse-backpressure)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-sse-backpressure?style=flat-square)](https://docs.rs/hyperlane-plugin-sse-backpressure)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Ecosystem](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-sse-backpressure/latest/)

</div>

---

## Overview

`hyperlane-plugin-sse-backpressure` governs Server-Sent Events (`text/event-stream`) connections at the edge and application layers by enforcing per-key and global stream caps, validating `Last-Event-ID` resume windows, stamping anti-buffering response headers, and providing bounded ring-buffer backpressure queues with watermark hysteresis and slow-consumer protection.

## Features

- **64-Shard Cache-Line-Aligned Stream Table**: `#[repr(align(128))]` sharded stream governor keyed by client IP (with O(1) DIR-16 IPv4 and merged binary-search IPv6 trusted-proxy `X-Forwarded-For` / `Forwarded` right-to-left peeling), tenant header, stream topic path, or composite keys via `XxHash3_64`.
- **SIMD/SWAR SSE & Resume Scanning**: 16-byte ARM64 NEON / x86_64 SSE2 and 64-bit SWAR scanners detect `Accept: text/event-stream` and validate `Last-Event-ID` headers without heap allocation, supporting bounded replay-window clamping.
- **Bounded Queue Watermark Policies**: `SseBackpressureQueue` enforces fixed capacity with high/low watermark hysteresis (`WatermarkState::Normal` / `WatermarkState::High`) and four overflow policies (`DropOldest`, `DropNewest`, `CoalesceLatest`, `DisconnectSlow`).
- **Heartbeat & Anti-Buffering Framing**: Precompiled `retry: <ms>\n\n` and `: keep-alive\n\n` frames plus automatic `X-Accel-Buffering: no`, `Cache-Control: no-cache, no-transform`, and diagnostic response header stamping.
- **Zero-Future Hot Path & Frozen Wire Frames**: `#[request_middleware(-173)]` and `#[response_middleware(-81)]` run synchronously via `try_handle_sync`, emitting pre-frozen HTTP/1.1 full and `HEAD` `429`/`503`/`400` wire frames (with HTTP/2 & HTTP/3 fallback), keep-alive summary slot reuse, segment-bounded path rules with 256-bit prefilters, `monitor_only` audit mode, 5 enterprise presets, and 32-stripe atomic telemetry.

## Installation

```toml
[dependencies]
hyperlane = "24"
hyperlane-plugin-sse-backpressure = "24"
```

## Quick Start

```rust,ignore
use hyperlane_plugin_sse_backpressure::{SseBackpressureConfig, SseBackpressurePlugin};

let config = SseBackpressureConfig::ai_token_stream();
let _engine = SseBackpressurePlugin::init(config)?;
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
