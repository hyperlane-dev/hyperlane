<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-feature-flags logo" height="120">

# hyperlane-plugin-feature-flags

**Zero-Allocation Feature Flags & Progressive Rollout Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-feature-flags)](https://crates.io/crates/hyperlane-plugin-feature-flags)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-feature-flags?style=flat-square)](https://docs.rs/hyperlane-plugin-feature-flags)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Plugin Ecosystem](../README.md) · [Workspace Overview](../../README.md)

</div>

---

## Overview

`hyperlane-plugin-feature-flags` provides deterministic progressive rollouts, multi-variant experimentation, targeting rules, live kill switches, and route gating for [`hyperlane`](../../README.md) with zero heap allocations on the evaluation fast path and zero-future `try_handle_sync` hook dispatch.

## Architecture & Capabilities

- **Deterministic Consistent-Hash Rollouts**: Hashes `(flag_name, subject)` with `XxHash3_64` into `0..10_000` basis points (sticky across restarts and replicas with zero RNG overhead).
- **Independent Multi-Variant Selection**: Uses a domain-separated `XxHash3_64` hash over `(flag_name, subject)` for weighted variant arms so changing rollout percentage never skews variant proportions.
- **Layered Targeting Precedence**: Evaluates global emergency kill switch, master enable toggle, `O(1)` `HashSetXxHash3_64` blocklist, `O(1)` allowlist, ordered `HeaderEquals`/`QueryEquals`/`PathPrefix` rules, and percentage rollout.
- **Read-Optimized Hot-Reloadable Snapshots**: Swaps compiled immutable `Arc<FlagSnapshot>` snapshots atomically on `reload(...)` or `set_kill_switch(...)` with a monotonic generation counter.
- **Route Gating with Prebuilt Wire Responses**: Enforces `RouteFlagGate` rules using preformatted HTTP/1.1 wire bytes (`404`/`503`) with HTTP/2, HTTP/3, and `HEAD`-safe fallback.
- **Cache-Line-Aligned Atomic Telemetry**: Tracks `evaluations`, `enabled_hits`, `disabled_hits`, and `gated_rejections` on 128-byte aligned relaxed atomics.

## Hook Order

| Hook                       | Type                | Priority | Purpose                                                                                             |
| :------------------------- | :------------------ | :------- | :-------------------------------------------------------------------------------------------------- |
| `FeatureFlagsRequestHook`  | Request Middleware  | `-87`    | Evaluates flags, attaches `FeatureFlagEvaluations` to `Context`, and enforces `RouteFlagGate` rules |
| `FeatureFlagsResponseHook` | Response Middleware | `-67`    | Emits optional compact `X-Feature-Flags` summary response header                                    |

## Quick Start

```rust
use hyperlane_plugin_feature_flags::{
    FeatureFlagsConfig, FeatureFlagsPlugin, FlagDefinition, FlagVariant, RouteFlagGate,
    TargetingCondition, TargetingRule,
};

let config = FeatureFlagsConfig::default()
    .with_emit_response_header(true)
    .with_flag(
        FlagDefinition::new("checkout_v2")
            .with_enabled(true)
            .with_rollout_bps(2_500)
            .with_allowlist(["qa-admin"])
            .with_rules([TargetingRule::new(
                TargetingCondition::HeaderEquals {
                    name: "x-beta".to_owned(),
                    value: "1".to_owned(),
                },
                true,
                "beta",
            )])
            .with_variants([
                FlagVariant::new("control", 5_000),
                FlagVariant::new("treatment", 5_000),
            ]),
    )
    .with_gate(RouteFlagGate::new("/checkout/v2", "checkout_v2").with_status(404));

FeatureFlagsPlugin::init(config);
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
