# hyperlane-plugin-graceful-drain

Zero-allocation hot-path enterprise graceful drain middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Highlights

- **Lock-Free Atomic Lifecycle State Machine**: Transitions cleanly across `Serving`, `SoftDraining`, `HardDraining`, and `Drained` with monotonic epochs, optional auto-escalation deadlines, and a zero-lock `Serving` fast path.
- **Load-Balancer Keep-Alive Recycling**: Automatically emits `Connection: close` on HTTP/1.1 responses during `SoftDraining` / `HardDraining` so upstream load balancers and Kubernetes ingress controllers drain connection pools cleanly without reset errors.
- **Frozen `503 Service Unavailable` Wire Frames**: Pre-serializes canonical HTTP/1.1 full and `HEAD` `503` rejection wire responses (including `Retry-After`, `Connection: close`, and optional `X-Drain-State` / `X-Graceful-Drain` headers) with transparent HTTP/2 and HTTP/3 fallback.
- **Exempt Paths, Methods & Constant-Time Bypass Tokens**: Protects liveness, readiness, and scrape probes (`/healthz`, `/readyz`, `/metrics`) using 256-bit first-byte prefilter masks, segment-bounded prefix matching, 1-cycle method bitmasks, and constant-time bypass header tokens.
- **Zero-Future Sync Hooks & 32-Stripe Telemetry**: Registers `GracefulDrainRequestHook` (`#[request_middleware(-150)]`) and `GracefulDrainResponseHook` (`#[response_middleware(-16)]`) with keep-alive `Context` slot reuse and 32 cache-line-aligned (`#[repr(align(128))]`) atomic counters including per-stripe in-flight request tracking.

## Quick Start

```rust,ignore
use hyperlane_plugin_graceful_drain::{
    GracefulDrainController, GracefulDrainPlugin, GracefulDrainPreset,
};

GracefulDrainPlugin::init_preset(GracefulDrainPreset::KubernetesPodTerm)?;
// When SIGTERM arrives:
GracefulDrainController::start_soft_drain();
```

## License

MIT
