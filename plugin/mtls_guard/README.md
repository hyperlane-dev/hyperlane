<center>

## hyperlane-plugin-mtls-guard

[![](https://img.shields.io/crates/v/hyperlane-plugin-mtls-guard.svg)](https://crates.io/crates/hyperlane-plugin-mtls-guard)
[![](https://img.shields.io/crates/d/hyperlane-plugin-mtls-guard.svg)](https://crates.io/crates/hyperlane-plugin-mtls-guard)
[![](https://img.shields.io/crates/l/hyperlane-plugin-mtls-guard.svg)](https://crates.io/crates/hyperlane-plugin-mtls-guard)

</center>

Zero-overhead zero-trust mutual TLS (`mTLS`) client certificate enforcement middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

### Highlights

- **Edge/Ingress Proxy Header Extraction**: Single-pass zero-allocation extraction of Envoy/Istio `X-Forwarded-Client-Cert` (`XFCC`) and Nginx/HAProxy/Cloudflare `X-SSL-Client-Verify`, `X-SSL-Client-S-DN`, `X-SSL-Client-I-DN`, `X-SSL-Client-Fingerprint`, and `X-SSL-Client-Not-After` headers.
- **Trusted-Proxy Anti-Spoofing Gate**: O(1) DIR-16 IPv4 lookup table and merged binary-search IPv6 CIDR matcher rejecting or stripping spoofed client-certificate headers sent by untrusted peers.
- **SIMD-Accelerated Parsing**: 16-byte ARM64 NEON / x86_64 SSE2 and 64-bit SWAR delimiter scanning and SHA-256 hex decoding.
- **Zero-Trust Identity Policy**: Certificate expiration validation (Unix epoch, IMF-fixdate, and OpenSSL GMT formats), CRL revoked SHA-256 fingerprint blocklist (always overriding allowlists), sorted binary-search SHA-256 fingerprint pinning, segment-bounded SPIFFE trust-domain and workload URI rules (`spiffe://<trust-domain>/<workload-path>`), case-insensitive Subject `CN` / `OU` / Issuer DN / DNS SAN allowlists, and per-route policy overrides.
- **Zero-Future Hot Path**: Pre-frozen HTTP/1.1 full and `HEAD` `401`/`403` wire frames with HTTP/2 & HTTP/3 fallback, keep-alive `Context` slot reuse, zero-future synchronous hooks (`#[request_middleware(-170)]` and `#[response_middleware(-77)]`), 5 enterprise presets, and 32-stripe 128-byte-aligned atomic telemetry.

### Quick Start

```rust
use hyperlane_plugin_mtls_guard::{
    MtlsGuardConfig, MtlsGuardPlugin, MtlsRouteRule,
};

let config = MtlsGuardConfig::spiffe_service_mesh()
    .with_allowed_spiffe_rule("spiffe://prod.mesh/ns/payments/*")
    .with_route_rule(MtlsRouteRule::exact("health", "/healthz").with_exempt(true));

MtlsGuardPlugin::init(config).expect("install mtls guard");
```
