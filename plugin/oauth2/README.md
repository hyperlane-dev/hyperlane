<div align="center">

# hyperlane-plugin-oauth2

**Zero-Allocation Hot-Path RFC 6749/6750/7662/7636 OAuth 2.0 & OIDC Resource Server Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-oauth2)](https://crates.io/crates/hyperlane-plugin-oauth2)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-oauth2?style=flat-square)](https://docs.rs/hyperlane-plugin-oauth2)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-oauth2` is an opt-in enterprise OAuth 2.0 & OIDC Resource Server middleware plugin for [`hyperlane`](../../README.md). It combines 16-byte NEON/SSE2 RFC 6750 Bearer token validation, pre-compiled 128-bit route/method scope bitmasks, a 32-shard cache-line-aligned TTL introspection cache, RFC 7636 PKCE (`S256` / `plain`) verification helpers, pre-serialized RFC 6750 `401`/`403` wire responses, zero-future `ServerHook::try_handle_sync` fast paths, `Enforce`/`Monitor` rollout modes, and 32-stripe atomic telemetry.

## Capabilities

- **SIMD RFC 6750 Bearer Token Extraction**: 16-byte `aarch64` NEON and `x86_64` SSE2 `b64token` charset validation with optional (disabled-by-default) query and `application/x-www-form-urlencoded` body extraction.
- **O(1) 128-Bit Scope Bitmask Authorization**: Pre-compiles route exact paths, segment-bounded prefixes, exclusions, and HTTP method bitmasks into 128-bit `All`/`Any` scope bitmask checks.
- **32-Shard Introspection Cache**: Cache-line-aligned (`#[repr(align(128))]`) shards with TTL clamping to token `exp`, configurable negative caching, bounded clock eviction, and explicit `revoke_token` / `clear_cache` invalidation.
- **RFC 7636 PKCE Verification**: Constant-time `PkceVerifier::verify` (`S256` via `ring` SHA-256 and `Plain`) and `PkceVerifier::derive_s256_challenge`.
- **RFC 6750 Error Challenges**: Prebuilt frozen HTTP/1.1 wire responses and structured HTTP/2/HTTP/3 responses emitting `WWW-Authenticate: Bearer realm="...", error="..."` and `Cache-Control: no-store`.
- **Claim Forwarding & Context Principal**: Attaches `OAuth2Principal` under `ATTR_OAUTH2_PRINCIPAL` and optionally forwards `X-OAuth2-Subject`, `X-OAuth2-Scopes`, `X-OAuth2-Client-Id`, and `X-OAuth2-Tenant` headers.
- **Zero-Future Synchronous Fast Path**: `OAuth2Hook::try_handle_sync` serves uninitialized, exempt, cached, and synchronous-introspector hits without allocating a future.

## Hook Priority

- `OAuth2Hook`: `#[request_middleware(-96)]` (runs immediately after `TenantHook` at `-98` and before `RateLimitHook` at `-95` and `AuthHook` at `-90`).

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_oauth2::*;

let introspector = StaticTokenIntrospector::new().with_token(
    "live_access_token_0123456789",
    OAuth2IntrospectionRecord::active("user-42")
        .with_client_id("web-app")
        .with_issuer("https://auth.example.com")
        .with_audience("payments-api")
        .with_scope_str("read:orders write:orders"),
);

let config = OAuth2Config::default()
    .with_realm("payments-api")
    .with_required_issuer("https://auth.example.com")
    .with_required_audience("payments-api")
    .with_forward_headers(true)
    .with_exempt_path("/healthz")
    .with_scope_rule(
        OAuth2ScopeRule::require_all(["write:orders"])
            .with_path_prefix("/api/orders")
            .with_methods_mask(METHOD_MASK_POST | METHOD_MASK_PUT),
    );

OAuth2Plugin::init(config, introspector).expect("oauth2 init");
```

## License

Licensed under the MIT License. See [LICENSE](../../LICENSE).
