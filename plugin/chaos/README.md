# hyperlane-plugin-chaos

Zero-allocation hot-path resilience and chaos engineering fault injection engine for Hyperlane.

## Features

- **Zero-Float Basis-Point Probability (`0..=10_000`)**: Supports per-thread `xoroshiro128++` random sampling and deterministic `XxHash3_64` sticky sampling by request header or path with Lemire multiply-high scaling and `0`-alloc sync bypass when disabled or skipped.
- **Lock-Free Runtime Kill-Switch**: Instantaneous `AtomicBool` `enable()`, `disable()`, and `is_enabled()` controls on both `ChaosEngine` and `ChaosPlugin` with zero locking.
- **Comprehensive Fault Types**:
  - **Latency Injection**: Fixed or bounded uniform jitter delay (`delay_min_ms..=delay_max_ms`).
  - **Abort / Status Injection**: Pre-built frozen HTTP/1.1 `500`, `502`, `503`, `504`, and `429` wire responses (body and `HEAD` variants) with automatic HTTP/2, HTTP/3, and `HEAD` fallback.
  - **Response Body Truncation & Corruption**: Configurable response body truncation or deterministic XOR byte corruption in the response phase.
  - **Header Injection**: Custom `(name, value)` response header injection validated at compile time via 16-byte NEON/SSE2 and 8-byte SWAR scanning.
- **Strict Traffic Scoping & Opt-In Guard**: Optional activation header guard (`activation_header`), segment-bounded include/exclude path prefixes, exact-path exclusions, and `u16` HTTP method bitmask scoping so chaos never leaks to unintended traffic.
- **Zero-Future Synchronous Fast Path & Modes**: Implements `ServerHook::try_handle_sync` at request middleware priority `-44` and response middleware priority `-53` across `Active`, `DryRun`, and `Monitor` modes with 32-stripe cache-line-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane_plugin_chaos::{ChaosAbortStatus, ChaosConfig, ChaosFault, ChaosPlugin};

let mut config: ChaosConfig = ChaosConfig::default();
config
    .set_fault_bps(500)
    .set_fault(ChaosFault::Abort(ChaosAbortStatus::ServiceUnavailable))
    .set_activation_header(Some(("x-chaos-enable".to_owned(), Some("1".to_owned()))));
let _engine = ChaosPlugin::init(config).expect("valid chaos config");
```

## License

MIT
