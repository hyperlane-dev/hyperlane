<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-http-signatures logo" height="120">

# hyperlane-plugin-http-signatures

**Zero-Allocation Hot-Path RFC 9421 HTTP Message Signatures Verification & Response Signing Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-http-signatures)](https://crates.io/crates/hyperlane-plugin-http-signatures)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-http-signatures?style=flat-square)](https://docs.rs/hyperlane-plugin-http-signatures)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-http-signatures/latest/)

</div>

---

## Overview

`hyperlane-plugin-http-signatures` implements **RFC 9421 HTTP Message Signatures** (`Signature` and `Signature-Input` RFC 8941 structured fields) for [`hyperlane`](../../README.md):

- **Three Cryptographic Algorithms**: Supports `hmac-sha256`, `hmac-sha512`, and `ed25519` backed by `ring` with precomputed HMAC key schedules and precompiled Ed25519 key pairs.
- **Lock-Free Thread-Cached Hot Key Rotation**: `HttpSignatureEngine::rotate_keys` and `HttpSignaturesPlugin::rotate_keys` atomically swap the compiled key ring and bump a monotonic generation counter; hot-path verification reads from a thread-local cached `Arc` snapshot without taking any lock.
- **16-Byte NEON/SSE2 Constant-Time Verification & RFC 8941 Validation**: Overlapping-tail 16-byte SIMD constant-time MAC comparison and structured-field key validation, plus zero-allocation stack `MaybeUninit` Base64 encode/decode and 2048-byte canonical signature-base assembly.
- **Timestamp Window, Clock Skew & 64-Way Sharded Replay Guard**: Monotonic `OnceLock` clock anchor (zero per-request `SystemTime::now()` syscalls) validates `created`, `expires`, key expiration, and `(keyid, nonce)` uniqueness across 64 cache-line-aligned shards.
- **Zero-Future Synchronous Fast Paths & Frozen `401` Wire Frames**: Both `HttpSignaturesRequestHook` (`#[request_middleware(-61)]`) and `HttpSignaturesResponseHook` (`#[response_middleware(-41)]`) execute synchronously in `try_handle_sync` with pre-baked HTTP/1.1 `401 Unauthorized` (`WWW-Authenticate: Signature`) GET and HEAD wire frames plus HTTP/2 and HTTP/3 fallback.
- **32-Stripe Cache-Line-Aligned Telemetry**: Lock-free counters for `verified`, all 8 structured rejection categories, `bypassed`, `monitored`, and `responses_signed`.

## Hook Priorities

- `HttpSignaturesRequestHook`: `#[request_middleware(-61)]` (runs after `GraphQlRequestHook` at `-62` and before `McpRequestHook` at `-60`).
- `HttpSignaturesResponseHook`: `#[response_middleware(-41)]` (runs after `ReportingApiResponseHook` at `-43`).

## Quick Start

```rust
use hyperlane_plugin_http_signatures::{
    HttpSignatureConfig, HttpSignatureKey, HttpSignaturesPlugin, ResponseSigningConfig,
};

fn configure_http_signatures() {
    let config: HttpSignatureConfig =
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"shared-secret"))
            .with_required_component("@authority")
            .with_require_nonce(true)
            .with_exempt_prefix("/healthz")
            .with_response_signing(
                ResponseSigningConfig::new("k1")
                    .with_covered_component("content-type")
                    .with_expires_in_secs(300),
            );
    HttpSignaturesPlugin::init(config).expect("valid HTTP signatures config");
}
```

## Verification

```sh
cargo clippy --locked -p hyperlane-plugin-http-signatures --all-features --all-targets -- -D warnings
cargo test --locked -p hyperlane-plugin-http-signatures --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
