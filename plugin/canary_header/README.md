# hyperlane-plugin-canary-header

Enterprise, zero-allocation hot-path canary traffic tagging, multi-cohort consistent-hash bucketing, header/cookie override routing, and upstream hint middleware for Hyperlane.

## Features

- **Deterministic Consistent-Hash Cohort Bucketing**: Hashes `salt || 0x1F || key` with `XxHash3_64` and maps directly into `0..10_000` basis points via division-free Lemire fast-range arithmetic (`((u128::from(digest) * 10_000) >> 64) as u16`). Supports `Header`, `Cookie`, `RemoteIp`, `Path`, and `HeaderOrIp` key sources.
- **Multi-Track Weighted Cohorts & Safe Overrides**: Supports any number of named cohorts with cumulative basis-point weights (`0..=10_000`), explicit override header (`X-Canary-Force`) validated with 16-byte SIMD/SWAR token scanning (`[A-Za-z0-9._-]`), and incoming sticky cookie lookup (`canary_cohort`) with SIMD semicolon parsing.
- **Path Include/Exclude Scoping**: Exact and segment-bounded trailing-`*` prefix path rules backed by 256-bit 2-byte mixed prefilter masks (`[u64; 4]`) and automatic small-slice vs `HashSetXxHash3_64` indexing.
- **Upstream Routing & Response Headers**: Injects `X-Canary-Cohort` (and optional `X-Canary-Bucket`) on requests, merges decision inputs into response `Vary` headers without duplication or overriding `*`, emits precompiled zero-allocation sticky `Set-Cookie` headers (`Path`, `Max-Age`, `HttpOnly`, `Secure`, `SameSite`), and echoes optional `X-Canary-Trace` diagnostics.
- **Zero-Future Sync Hooks, Keep-Alive Reuse & Telemetry**: Registers `CanaryHeaderRequestHook` (`#[request_middleware(-159)]`) and `CanaryHeaderResponseHook` (`#[response_middleware(-7)]`) with zero-future `try_handle_sync`, keep-alive `CanaryHeaderSummary` slot reuse, `monitor_only` dry-run mode, 5 enterprise presets (`progressive_rollout`, `header_override_only`, `sticky_cookie_canary`, `internal_dogfood`, `monitor_audit`), and 32-stripe `#[repr(align(128))]` atomic telemetry.

## Middleware Priorities

- `CanaryHeaderRequestHook`: `#[request_middleware(-159)]`
- `CanaryHeaderResponseHook`: `#[response_middleware(-7)]`

## Quick Start

```rust
use hyperlane_plugin_canary_header::{CanaryCohort, CanaryHeaderConfig, CanaryHeaderPlugin};

let config = CanaryHeaderConfig::progressive_rollout(1_500)
    .with_cohorts([
        CanaryCohort::new("canary", 1_000),
        CanaryCohort::new("shadow-v2", 500),
        CanaryCohort::new("stable", 8_500),
    ])
    .with_include_paths(["/api/*"])
    .with_exclude_paths(["/api/healthz"])
    .with_emit_bucket_header(true)
    .with_emit_trace_header(true);

let _plugin = CanaryHeaderPlugin::init(config).expect("valid canary config");
```
