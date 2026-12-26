<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane Signed Cookies Plugin logo" height="120">

# hyperlane-plugin-signed-cookies

**Zero-Allocation RFC 6265bis Signed & Key-Rotated Cookie Integrity Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-signed-cookies)](https://crates.io/crates/hyperlane-plugin-signed-cookies)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-signed-cookies?style=flat-square)](https://docs.rs/hyperlane-plugin-signed-cookies)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md)

</div>

---

## Overview

`hyperlane-plugin-signed-cookies` provides tamper-evident RFC 6265bis cookie signing, verification, and zero-downtime multi-key rotation for [`hyperlane`](../../README.md):

- **Precomputed-Midstate Pure-Rust HMAC-SHA256**: Precomputes `(ipad, opad)` SHA-256 midstates per key, binds the cookie name inside the MAC (`v1.<kid>.<ts>.<name>=<value>`), encodes 32-byte tags into 43-byte `MaybeUninit` Base64URL stack buffers, and verifies tags in constant time.
- **Zero-Downtime Key Rotation**: Configure one active signing `kid` alongside retired verification keys; cookies signed by retired keys are verified cleanly, flagged `rotation_needed`, and transparently re-signed onto outgoing `Set-Cookie` headers.
- **SIMD RFC 6265 Cookie Parsing**: Uses 16-byte NEON (`aarch64`) / SSE2 (`x86_64`) and 8-byte SWAR fallback scanning for `Cookie` header splitting and token/value validation.
- **RFC 6265bis Prefix Enforcement**: Validates or automatically hardens `__Host-` (`Secure`, `Path=/`, no `Domain`) and `__Secure-` (`Secure`) invariants on outgoing `Set-Cookie` headers.
- **Zero-Future Fast Paths & 32-Stripe Telemetry**: `ServerHook::try_handle_sync` executes without future allocation for bypasses, verified requests, and response signing, tracking `verified`, `signed`, `rotated`, `tampered`, `expired`, and `skipped` across 32 cache-line-aligned (`#[repr(align(128))]`) atomic stripes.

## Hook Priorities

- `SignedCookiesRequestHook`: `#[request_middleware(-94)]` (runs after `RateLimitHook` at `-95` and before `AuthHook` at `-90` / `SessionRequestHook` at `-85`).
- `SignedCookiesResponseHook`: `#[response_middleware(-69)]` (runs after `SessionResponseHook` at `-70` and before `CanaryResponseHook` at `-68` / `CacheResponseHook` at `-65`).

## Quick Start

```rust
use hyperlane_plugin_signed_cookies::*;

let config: SignedCookiesConfig =
    SignedCookiesConfig::with_active_key("k2", b"active-secret-key-32-bytes-long!".to_vec())
        .with_verification_key(SigningKeyConfig::from_secret(
            "k1",
            b"retired-secret-key-32-bytes-long".to_vec(),
        ))
        .with_max_age_secs(Some(3600))
        .with_prefix_enforcement(PrefixEnforcement::AutoHarden)
        .with_tamper_policy(TamperPolicy::StripTampered);

SignedCookiesPlugin::init(config)?;
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
