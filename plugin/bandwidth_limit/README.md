<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-bandwidth-limit logo" height="120">

# hyperlane-plugin-bandwidth-limit

**Zero-Overhead Lock-Free Bandwidth Shaping & Token-Bucket Byte-Pacing Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-bandwidth-limit)](https://crates.io/crates/hyperlane-plugin-bandwidth-limit)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-bandwidth-limit?style=flat-square)](https://docs.rs/hyperlane-plugin-bandwidth-limit)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-bandwidth-limit/latest/)

</div>

---

## Overview

`hyperlane-plugin-bandwidth-limit` provides enterprise request and response bandwidth shaping and byte-rate pacing for [`hyperlane`](../../README.md) servers. It uses lock-free 32-stripe cache-line-aligned (`#[repr(align(128))]`) atomic GCRA token buckets with pure `u128` integer nanosecond arithmetic (zero float division and zero heap allocations on the hot path).

### Highlights

- **Lock-Free 32-Stripe Token Buckets**: Cache-line-isolated (`#[repr(align(128))]`) atomic CAS per-client, per-route, and global byte-rate limiters supporting burst capacity (`burst_bytes`) and sustained refill (`bytes_per_sec`) via integer nanosecond arithmetic.
- **Request Pre-Check & Response Pacing**: Enforces optional request body caps (`max_request_bytes`) and byte-rate limits during `#[request_middleware(-158)]`, and meters/paces response bodies during `#[response_middleware(-8)]`.
- **Flexible Enforcement Actions**: Supports smooth asynchronous byte-pacing delays (`BandwidthAction::Throttle` up to `max_throttle_delay_ms`) and frozen HTTP/1.1 `429 Too Many Requests` or `509 Bandwidth Limit Exceeded` wire responses (full and `HEAD`) with `Retry-After`, `X-Bandwidth-Limit`, and `X-Bandwidth-Remaining` headers plus HTTP/2 and HTTP/3 fallback.
- **Path Rules & MIME Targeting**: Segment-bounded `excluded_paths`, `excluded_prefixes`, and `path_rules` with 256-bit first-byte prefix prefilter masks, plus SIMD/SWAR ASCII case-insensitive `Content-Type` inclusion/exclusion filters and `min_response_bytes` bypass thresholds.
- **Client Key Extraction & Telemetry**: Extracts client keys from `Global`, `RemoteIp`, `X-Forwarded-For`, or custom headers; includes `monitor_only` audit mode, keep-alive `BandwidthLimitSummary` slot reuse, zero-future `try_handle_sync`, 5 enterprise presets, and 32-stripe atomic `BandwidthLimitStats`.

## Installation

```toml
[dependencies]
hyperlane = "24.92.0"
hyperlane-plugin-bandwidth-limit = "24.92.0"
```

## Quick Start

```rust
use hyperlane::{Server, ServerConfig};
use hyperlane_plugin_bandwidth_limit::{
    BandwidthLimitConfig, BandwidthLimitPlugin, BandwidthLimitPreset,
    BandwidthLimitRequestHook, BandwidthLimitResponseHook, BandwidthPathRule,
};

async fn run() {
    let mut config = BandwidthLimitConfig::from_preset(BandwidthLimitPreset::MediaCdn);
    config
        .add_excluded_prefix("/health")
        .add_path_rule(BandwidthPathRule::new("/downloads", 5 * 1024 * 1024, 1024 * 1024));

    let _engine = BandwidthLimitPlugin::init(config).unwrap();

    let mut server = Server::default();
    server
        .server_config(ServerConfig::default())
        .request_middleware::<BandwidthLimitRequestHook>()
        .response_middleware::<BandwidthLimitResponseHook>();
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
