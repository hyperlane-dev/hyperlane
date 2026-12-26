# hyperlane-plugin-forwarded

Zero-allocation hot-path RFC 7239 `Forwarded`, `X-Forwarded-*`, and `X-Real-IP` trusted-proxy chain resolution and anti-spoofing middleware plugin for Hyperlane.

## Highlights

- **Precompiled CIDR Trusted-Proxy Matcher**: IPv4 (`/0..=32` `u32` bitmasks) and IPv6 (`/0..=128` `u128` bitmasks) with IPv4-mapped IPv6 canonicalization (`::ffff:127.0.0.1` -> `127.0.0.1`) and built-in presets (`LoopbackOnly`, `PrivateRfc1918`, `CustomCidrs`).
- **Anti-Spoofing Right-to-Left Hop Walk**: Starts from the socket peer IP. Untrusted peers never influence resolved client IP, protocol, or host; spoofed forwarding headers are optionally stripped in `Enforce` mode. Trusted peers walk `Forwarded` or `X-Forwarded-For` right-to-left up to `max_trusted_hops` and stop at the first untrusted IP.
- **16-Byte SIMD Delimiter & CTL Scanning**: Mandatory NEON (`aarch64`) / SSE2 (`x86_64`) and 8-byte SWAR scanners accelerate RFC 7239 parsing and reject CRLF/control-byte header injection.
- **Context Attribute Propagation**: Publishes `client_ip`, `client_proto`, `client_host`, and `forwarded_info` into `Context` attributes for downstream middleware and handlers.
- **Zero-Future Synchronous Hook**: `ForwardedRequestHook` (`#[request_middleware(-116)]`) executes synchronously via `ServerHook::try_handle_sync` with 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Middleware Priority

- `ForwardedRequestHook`: `#[request_middleware(-116)]` (runs between `AuditHook` at `-118` and `MetricsHook` at `-115`, before application middleware and route handlers).

## Quick Start

```rust,ignore
use hyperlane::*;
use hyperlane_plugin_forwarded::*;

let config: ForwardedConfig = ForwardedConfig::default()
    .with_trusted_preset(TrustedProxyPreset::PrivateRfc1918)
    .with_max_trusted_hops(4);
let _: &ForwardedEngine = ForwardedPlugin::init(config);
```

## License

MIT — see [LICENSE](../../LICENSE).
