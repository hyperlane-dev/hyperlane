# hyperlane-plugin-shadow

Zero-allocation hot-path traffic shadowing and dark-launch mirroring engine for Hyperlane.

## Features

- **Zero-Float Basis-Point Sampling (`0..=10_000`)**: Supports per-thread `xoroshiro128++` random sampling and deterministic `XxHash3_64` sticky sampling by header or path, with immediate `0`-alloc sync bypass for unsampled traffic.
- **Lock-Free Bounded Non-Blocking Dispatch Queue**: Strictly bounded MPSC queue with immediate drop-on-full backpressure so slow or failing shadow upstreams never block primary request throughput or p99 latency.
- **Route, Method, Header & Body-Cap Scoping**: Segment-bounded include/exclude prefixes, exact-path exclusion, `u16` HTTP method bitmask (`METHOD_MASK_ALL`, `METHOD_MASK_SAFE`), required-header cohort filters, body size caps, and automatic shadow-loop prevention.
- **Configurable Header Transformation & SIMD Validation**: Strips sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`), injects `X-Shadow-Traffic`, `X-Shadow-Target`, correlation IDs, and custom headers, validated at compile time with 16-byte NEON/SSE2 and 8-byte SWAR fallback.
- **Zero-Future Synchronous Fast Path & Modes**: Implements `ServerHook::try_handle_sync` at request middleware priority `-45` across `Active`, `DryRun`, and `Monitor` modes with 32-stripe cache-line-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane_plugin_shadow::{ShadowConfig, ShadowPlugin};

let mut config: ShadowConfig = ShadowConfig::default();
config.set_sample_bps(1000);
let _engine = ShadowPlugin::init(config).expect("valid shadow config");
```

## License

MIT
