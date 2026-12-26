<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-signing logo" height="120">

# hyperlane-plugin-signing

**HMAC-SHA256 HTTP Request Signature Verification & Anti-Replay Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-signing)](https://crates.io/crates/hyperlane-plugin-signing)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-signing?style=flat-square)](https://docs.rs/hyperlane-plugin-signing)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-signing/latest/)

</div>

---

## Overview

`hyperlane-plugin-signing` provides ultra-fast HMAC-SHA256 HTTP request signature verification and anti-replay protection for [`hyperlane`](../../README.md):

- **Zero-Dependency FIPS 180-4 SHA-256 & Precomputed Midstates**: Precomputes HMAC `ipad`/`opad` SHA-256 midstates per key ID once at compile time with zero key re-hashing per request.
- **Multi-Key Rotation Ring with Expiration**: `O(1)` `HashMapXxHash3_64` `kid -> CompiledKey` lookup supporting zero-downtime key rotation and automatic retirement via `expires_at`.
- **Zero-Allocation Streaming Canonical Signing Base**: Feeds method, path, sorted query, timestamp, nonce, configured signed headers, and SHA-256 body digest directly into the precomputed HMAC midstate without allocating a canonical `String`.
- **Constant-Time Verification & Anti-Replay Guard**: Constant-time MAC comparison, monotonic `OnceLock` clock-skew validation (zero per-request `SystemTime::now()` syscalls), and a 64-way `#[repr(align(128))]` sharded bounded nonce replay guard.
- **Zero-Future Synchronous Fast Path & Prebuilt `401`**: Evaluates verified, bypassed, and monitor-mode traffic synchronously in `try_handle_sync` and rejects invalid requests with a prebuilt HTTP/1.1 `401 Unauthorized` (`WWW-Authenticate: Signature`) response plus H2/H3/HEAD fallback.
- **32-Stripe Cache-Line-Isolated Telemetry**: Lock-free `verified`, `rejected_missing`, `rejected_unknown_key`, `rejected_expired`, `rejected_replay`, `rejected_signature`, and `bypassed` counters.
- **Hook Priority**: `SigningRequestHook` runs at `-91`. Uninitialized hooks remain completely transparent (`Status::Continue`).

## Installation

```toml
[dependencies]
hyperlane = "24.10.0"
hyperlane-plugin-signing = "24.10.0"
```

## Quick Start

```rust
use hyperlane_plugin_signing::{
    SIGNING_METHOD_DELETE, SIGNING_METHOD_POST, SIGNING_METHOD_PUT, SigningConfig, SigningKey,
    SigningPlugin,
};

fn configure_signing() {
    let config: SigningConfig = SigningConfig::with_single_key(SigningKey::new("k2", b"primary-secret"))
        .with_key(SigningKey::new("k1", b"retiring-secret").with_expires_at(1_900_000_000))
        .with_signed_header("content-type")
        .with_include_prefix("/api/v1")
        .with_exempt_prefix("/api/v1/health")
        .with_method_mask(SIGNING_METHOD_POST | SIGNING_METHOD_PUT | SIGNING_METHOD_DELETE)
        .with_max_skew_secs(300);
    SigningPlugin::init(config).expect("valid signing configuration");
}
```

## Verification

```sh
cargo clippy --locked -p hyperlane-plugin-signing --all-features --all-targets -- -D warnings
cargo test --locked -p hyperlane-plugin-signing --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
