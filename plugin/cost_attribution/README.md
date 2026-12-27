<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-cost-attribution logo" height="120">

# hyperlane-plugin-cost-attribution

**Zero-Overhead Per-Tenant & Per-Route FinOps Cost Metering and Chargeback Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-cost-attribution)](https://crates.io/crates/hyperlane-plugin-cost-attribution)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-cost-attribution?style=flat-square)](https://docs.rs/hyperlane-plugin-cost-attribution)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-cost-attribution/latest/)

</div>

---

## Overview

`hyperlane-plugin-cost-attribution` provides enterprise FinOps cost attribution, compute/byte/API-unit metering, budget ceiling enforcement, and chargeback telemetry for [`hyperlane`](../../README.md) servers. It uses a lock-free 64-shard cache-line-aligned (`#[repr(align(128))]`) atomic per-tenant ledger with pure fixed-point `u64` micro-credit arithmetic (zero floating-point math and zero mutex locks on the hot path).

### Highlights

- **Lock-Free 64-Shard Atomic Tenant Ledger**: Cache-line-isolated (`#[repr(align(128))]`) atomic per-tenant micro-credit counters supporting real-time `tenant_snapshot`, `all_snapshots`, `drain_snapshots`, and `reset_tenant` FinOps export APIs.
- **Exact Fixed-Point Micro-Credit Cost Model**: Combines base per-request units, segment-bounded route-prefix multipliers (basis points, `10_000 = 1.00x`) and per-route unit overrides with 256-bit prefix masks, request ingress KiB and response egress KiB byte costs, wall-clock compute-ms duration costs, and HTTP status-class weighting (`2xx`/`3xx`/`4xx`/`5xx`, e.g., waiving `5xx` errors).
- **Flexible Tenant Extraction & SIMD Validation**: Extracts tenant IDs from configurable request headers (`X-Tenant-Id`, `X-Api-Key`), cookies, or 0-based path segments with fallback default tenant and 16-byte ARM64 NEON / x86_64 SSE2 / 64-bit SWAR tenant-ID validation (`len <= 64`).
- **Soft & Hard Budget Enforcement + Chargeback Headers**: Emits `X-Cost-Budget-Warning` on soft thresholds, enforces hard per-tenant ceilings with frozen HTTP/1.1 `402 Payment Required` or `429 Too Many Requests` wire frames (full and `HEAD`) plus HTTP/2 and HTTP/3 fallback, and stamps `X-Request-Cost-Units`, `X-Tenant-Cost-Total`, and `X-Cost-Route-Tier` response headers.
- **Zero-Future Fast Path & Enterprise Telemetry**: Includes `monitor_only` dry-run mode, keep-alive `CostAttributionSummary` slot reuse, zero-future synchronous hooks (`#[request_middleware(-163)]` and `#[response_middleware(-3)]`), five enterprise presets, and 32-stripe atomic `CostAttributionStats`.

## Installation

```toml
[dependencies]
hyperlane = "24.98.0"
hyperlane-plugin-cost-attribution = "24.98.0"
```

## Quick Start

```rust
use hyperlane::{Server, ServerConfig};
use hyperlane_plugin_cost_attribution::{
    CostAttributionConfig, CostAttributionPlugin, CostAttributionPreset,
    CostAttributionRequestHook, CostAttributionResponseHook, CostRouteRule, TenantBudgetRule,
};

async fn run() {
    let mut config = CostAttributionConfig::from_preset(CostAttributionPreset::SaasApiTiered);
    config
        .add_excluded_prefix("/health")
        .add_route_rule(CostRouteRule::new("/v1/inference", "ai-gpu", 50_000))
        .add_tenant_budget(TenantBudgetRule::new("acme", Some(80_000), Some(100_000)));

    let _engine = CostAttributionPlugin::init(config).unwrap();

    let mut server = Server::default();
    server
        .server_config(ServerConfig::default())
        .request_middleware::<CostAttributionRequestHook>()
        .response_middleware::<CostAttributionResponseHook>();
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
