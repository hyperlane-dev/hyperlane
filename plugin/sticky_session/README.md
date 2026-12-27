# hyperlane-plugin-sticky-session

Enterprise zero-allocation HMAC-SHA256-signed consistent-hash sticky upstream affinity cookie middleware plugin for [Hyperlane](../../README.md).

## Features

- **Precomputed HMAC-SHA256 Midstates & Dual-Key Rotation**: Signs compact `<backend_id>.<exp_unix_secs>.<sig_b64url>` cookies using precomputed FIPS 180-4 SHA-256 inner/outer block midstates (only 2 block compressions per verify/sign), `O(1)` primary/secondary key verification, automatic seamless rotation, and constant-time SIMD 32-byte MAC comparison.
- **`O(1)` Consistent-Hash Pool & Lock-Free Failover**: Steady-state 256-slot weighted consistent bucket table (`O(1)` array lookup) backed by dynamic Weighted Rendezvous (HRW) failover when any backend is marked unhealthy or draining via lock-free atomic flags (`set_backend_health` / `set_backend_draining`).
- **SIMD `Cookie` Scanner & Strict Cookie Hardening**: 16-byte ARM64 NEON / x86_64 SSE2 `Cookie` delimiter scanner, sliding renewal windows, RFC 6265bis `__Host-`/`__Secure-`/`SameSite=None` invariant enforcement, prebuilt static `Set-Cookie` attributes, and `Vary: Cookie` header merging.
- **Zero-Future Synchronous Hooks & Keep-Alive Reuse**: Both `StickySessionRequestHook` (`#[request_middleware(-160)]`) and `StickySessionResponseHook` (`#[response_middleware(-6)]`) execute completely in `try_handle_sync`, reusing keep-alive `Context` slots and tracking 32-stripe `#[repr(align(128))]` atomic telemetry (`StickySessionStats`).
- **Five Enterprise Presets**: `StandardWeb`, `StrictSecureApi`, `WeightedCanaryPool`, `KeyRotationReady`, and `MonitorAudit` (`monitor_only` dry-run mode).

## Usage

```rust
use hyperlane_plugin_sticky_session::*;

let config: StickySessionConfig = StickySessionConfig::standard_web()
    .with_backends([
        StickyBackend::new("us-east-1a").with_weight(2),
        StickyBackend::new("us-east-1b").with_weight(1),
    ])
    .with_primary_key(b"0123456789abcdef0123456789abcdef".to_vec())
    .with_excluded_paths(["/healthz", "/readyz"]);

let engine: StickySessionEngine = StickySessionPlugin::init(config).unwrap();
```

## License

MIT
