# hyperlane-plugin-adaptive-timeout

Enterprise zero-overhead EWMA and rolling log2-bucket p99 latency-driven dynamic request timeout and deadline budget controller middleware plugin for [Hyperlane](../../README.md).

## Features

- **Lock-Free Fixed-Point EWMA & Rolling Log2-Bucket Histogram**: Tracks per-route-group and global request latency using zero-float fixed-point integer EWMA (`<< 8` scale) and 64 half-octave log2 buckets (`O(1)` `leading_zeros` indexing, 128-byte cache-line aligned) with automatic rolling decay and cached atomic `effective_timeout_ms` (`clamp(base_multiplier * percentile_ms, min_timeout_ms, max_timeout_ms)`) plus cold-start `initial_timeout_ms` protection until `min_samples` are observed.
- **Fast SWAR Client Deadline Propagation & Clamping**: Parses `X-Request-Timeout`, `Grpc-Timeout`, or custom deadline headers via zero-allocation SWAR ASCII parsing, clamping client deadlines strictly within `[min_timeout_ms, effective_timeout_ms]`.
- **Keep-Alive Context Budget & Async Helper**: Stores `AdaptiveTimeoutSummary` in a reusable `Context` attribute slot, exposes `AdaptiveTimeoutPlugin::remaining_budget_ms` and `AdaptiveTimeoutPlugin::run_with_budget`, and enforces expired deadlines with frozen HTTP/1.1 `504 Gateway Timeout` full and `HEAD` wire frames (`Retry-After` and `X-Adaptive-Timeout-Ms`) plus HTTP/2 and HTTP/3 fallback.
- **Segment-Bounded Route Rules, Exclusions & Presets**: Supports longest-prefix-first `AdaptiveRouteRule` overrides with 256-bit first-byte prefix masks, `excluded_paths` / `excluded_prefixes`, optional `X-Adaptive-Timeout-Ms` / `X-Adaptive-P99-Ms` response headers, `monitor_only` audit mode, zero-future synchronous hooks (`#[request_middleware(-162)]` and `#[response_middleware(-4)]`), five enterprise presets (`LowLatencyApi`, `BalancedWeb`, `StrictGateway`, `TolerantBatch`, `MonitorAudit`), and 32-stripe cache-line-aligned atomic telemetry (`AdaptiveTimeoutStats`).

## Usage

```rust
use hyperlane_plugin_adaptive_timeout::*;

let config: AdaptiveTimeoutConfig = AdaptiveTimeoutConfig::balanced_web()
    .with_route_rule(
        AdaptiveRouteRule::new("/api/v1/search")
            .with_min_timeout_ms(50)
            .with_initial_timeout_ms(500)
            .with_max_timeout_ms(2_500)
            .with_base_multiplier_millis(2_000),
    )
    .with_excluded_paths(["/healthz", "/readyz"]);

let engine: AdaptiveTimeoutEngine = AdaptiveTimeoutPlugin::init(config).unwrap();
```

## License

MIT
