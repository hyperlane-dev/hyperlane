# hyperlane-plugin-hedged-request

Enterprise zero-overhead tail-latency cutting Hedged Request Coordinator and token-budgeted retry policy middleware plugin for [Hyperlane](../../README.md), inspired by Google's _The Tail at Scale_.

## Features

- **Lock-Free 32-Bucket Logarithmic Latency Histogram**: Tracks per-route-tier and global request latencies using 128-byte cache-line-aligned `[AtomicU64; 32]` buckets (`O(1)` `leading_zeros` indexing, zero heap allocation on the hot path) with automatic rolling decay, cold-start protection, adaptive quantile hedge delay (`p90`/`p95`/`p99` clamped to `[min_hedge_delay_ms, max_hedge_delay_ms]`), and fixed-delay edge mode.
- **Token-Budgeted Anti-Storm Throttling & In-Flight Circuit Breaker**: Replenishes fixed-point hedge credits per eligible request (`max_hedge_ratio_bps`, e.g., `1000` bps = 10% cap) and enforces `max_inflight_hedges` with RAII `HedgePermit` guards so hedging automatically throttles to zero under downstream saturation.
- **Safe Idempotency, Anti-Amplification & Opt-Out Guards**: Gates safe methods (`GET`/`HEAD`/`OPTIONS` bitmask) with optional `Idempotency-Key` opt-in for `POST`/`PUT`, detects inbound `X-Hedge-Attempt` headers to prevent recursive hedging amplification, and respects `Cache-Control: no-store`, `X-No-Hedge: 1`, and segment-bounded route exclusions.
- **Keep-Alive Coordination, Presets & 32-Stripe Telemetry**: Reuses a `HedgedRequestSummary` slot in `Context`, exposes `HedgedRequestPlugin::execute_hedged` async coordinator, emits `X-Hedge-Policy`, `X-Hedge-Delay-Ms`, `X-Hedge-Eligible`, `X-Hedge-Budget-Remaining`, and `X-Hedge-Attempt` headers, runs zero-future synchronous hooks (`#[request_middleware(-168)]` and `#[response_middleware(-73)]`), ships five enterprise presets (`TailAtScaleP95`, `AggressiveReadP90`, `Conservative5PctBudget`, `FixedDelayEdge`, `MonitorAudit`), and records 32-stripe cache-line-aligned `HedgedRequestStats`.

## Usage

```rust
use hyperlane_plugin_hedged_request::*;

let config: HedgedRequestConfig = HedgedRequestConfig::tail_at_scale_p95()
    .with_route_rule(
        HedgedRouteRule::new("/api/v1/catalog")
            .with_min_hedge_delay_ms(5)
            .with_initial_hedge_delay_ms(25)
            .with_max_hedge_delay_ms(250),
    )
    .with_excluded_paths(["/healthz", "/readyz"]);

let engine: HedgedRequestEngine = HedgedRequestPlugin::init(config).unwrap();
```

## License

MIT
