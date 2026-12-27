<div align="center">

# hyperlane-plugin-jwks-verifier

Zero-overhead enterprise JWT and JWKS verification middleware for [`hyperlane`](../../README.md).

</div>

## Overview

`hyperlane-plugin-jwks-verifier` validates inbound JWTs against a live 64-shard JWKS keyset cache before requests reach application handlers. It enforces strict algorithm allowlists (`HS256`, `RS256`, `PS256`, `ES256`, `EdDSA`), blocks `alg: "none"` and RSA/EC-as-HMAC algorithm-confusion attacks, supports zero-downtime `kid` key rotation with configurable grace windows, caches verified tokens across 64 cache-line-aligned shards via `XxHash3_64`, injects verified claims into `Context` with keep-alive slot reuse, emits RFC 6750 `WWW-Authenticate` and optional diagnostic response headers, and serves frozen HTTP/1.1 `401`/`403` full and `HEAD` wire frames with zero-future synchronous hooks (`#[request_middleware(-171)]` and `#[response_middleware(-78)]`).

## Features

- **64-Shard Lock-Free JWKS Keyset & Token Cache**: Cache-line-aligned (`#[repr(align(128))]`) shards with `XxHash3_64` lookup and collision-proof token byte comparison.
- **Zero-Allocation JWT Parsing**: NEON (`aarch64`), SSE2 (`x86_64`), and SWAR 3-part dot splitter paired with stack-buffered Base64URL decoding (`[MaybeUninit<u8>; N]`).
- **Cryptographic Verification & Security Guards**: Hardware-backed `HS256`, `RS256`, `PS256`, `ES256`, and `EdDSA` via `ring`, explicit `alg: "none"` rejection, and strict `kty`/`alg` confusion guards.
- **Zero-Downtime Key Rotation**: Live `load_jwks_json` and `rotate_jwks_json` with configurable `rotation_grace_secs` fallback for recently retired keys.
- **Claims & Authorization Policy**: `iss`, `aud` (string or array), `sub`, `exp`, `nbf`, `iat`, `clock_skew_secs`, `max_token_age_secs`, required OAuth2/OIDC scopes (`scope` / `scp`), and exact custom claims.
- **Flexible Token Extraction & Bypass**: `Authorization: Bearer`, custom request header, and cookie extraction; segment-bounded path/method bypasses accelerated by 256-bit first-byte prefilters.
- **Five Enterprise Presets**: `StrictApi`, `Oauth2Oidc`, `ServiceMesh`, `MultiTenant`, and `MonitorAudit` (`monitor_only` dry-run mode).
- **32-Stripe Atomic Telemetry**: Cache-line-isolated counters for fresh verifications, cache hits, grace-key hits, bypasses, `401`/`403` rejections, algorithm-confusion blocks, and live key/cache gauges.

## Usage

```rust
use hyperlane_plugin_jwks_verifier::{
    JwksVerifierConfig, JwksVerifierPlugin, JwksVerifierPreset,
};

let config = JwksVerifierConfig::from_preset(JwksVerifierPreset::Oauth2Oidc)
    .with_allowed_issuer("https://idp.example.com")
    .with_allowed_audience("payments-api")
    .with_required_scope("orders:read")
    .with_bypass_path("/healthz")
    .with_initial_jwks_json(r#"{"keys":[...]}"#);

let engine = JwksVerifierPlugin::init(config)?;
```
