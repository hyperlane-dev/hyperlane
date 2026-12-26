<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-quota logo" height="120">

# hyperlane-plugin-quota

**Multi-Tier Cost-Weighted Sliding-Quota & Usage-Metering Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-quota)](https://crates.io/crates/hyperlane-plugin-quota)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-quota?style=flat-square)](https://docs.rs/hyperlane-plugin-quota)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-quota/latest/)

</div>

---

## Overview

`hyperlane-plugin-quota` provides ultra-fast multi-tier API quota enforcement and usage metering for [`hyperlane`](../../README.md):

- **64-Way `#[repr(align(128))]` Sharded Quota Store**: Lock-free packed `AtomicU64` dual-window weighted sliding-quota accounting on steady-state checks with bounded capacity eviction for DoS safety.
- **Multi-Tier Plans & Weighted Route Costs**: Named plans (`free`, `pro`, `enterprise`, or custom) with `(window_secs, budget, soft_warn_bps, overage_limit)`, `O(1)` exact-route lookup, and longest segment-bounded prefix cost tables.
- **Standard Quota Headers & Fast Wire `429`**: Emits `X-Quota-Limit`, `X-Quota-Remaining`, `X-Quota-Reset`, and optional `X-Quota-Warning`, rejecting exhausted callers with a prebuilt HTTP/1.1 `429 Too Many Requests` + `Retry-After` response and H2/H3/HEAD-safe fallback.
- **Response Payload-Byte Metering**: Optional `QuotaResponseHook` charges response payload bytes synchronously with zero future allocation.
- **32-Stripe Cache-Line-Isolated Telemetry**: Lock-free `allowed`, `warned`, `overage_allowed`, `rejected_quota`, and `bypassed` counters.
- **Hook Priority**: `QuotaRequestHook` runs at `-86`; `QuotaResponseHook` runs at `80`. Uninitialized hooks remain completely transparent (`Status::Continue`).

## Installation

```toml
[dependencies]
hyperlane = "24.10.0"
hyperlane-plugin-quota = "24.10.0"
```

## Quick Start

```rust
use hyperlane::Server;
use hyperlane_plugin_quota::{
    QUOTA_METHOD_POST, QuotaConfig, QuotaPlan, QuotaPlugin, RouteCost,
};

fn configure_quota() {
    let config: QuotaConfig = QuotaConfig::with_default_plan_name("free")
        .with_plan(
            QuotaPlan::new("free", 60, 100)
                .with_soft_warn_bps(8_000)
                .with_overage_limit(20),
        )
        .with_plan(QuotaPlan::new("pro", 60, 5_000).with_soft_warn_bps(9_000))
        .with_route(RouteCost::exact("/v1/search", 5).with_methods(QUOTA_METHOD_POST))
        .with_route(RouteCost::prefix("/v1/ai", 10))
        .with_exempt_prefix("/healthz")
        .with_response_bytes_per_unit(4096);
    QuotaPlugin::init(config).expect("valid quota configuration");
}
```

## Verification

```sh
cargo clippy --locked -p hyperlane-plugin-quota --all-features --all-targets -- -D warnings
cargo test --locked -p hyperlane-plugin-quota --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
