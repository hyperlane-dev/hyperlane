<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-acme logo" height="120">

# hyperlane-plugin-acme

**Zero-Allocation Hot-Path RFC 8555 ACME HTTP-01 Automated TLS Certificate Challenge Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-acme)](https://crates.io/crates/hyperlane-plugin-acme)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-acme?style=flat-square)](https://docs.rs/hyperlane-plugin-acme)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Ecosystem](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-acme/latest/)

</div>

---

## Overview

`hyperlane-plugin-acme` provides zero-overhead, RFC 8555 §8.3 compliant ACME HTTP-01 certificate challenge middleware for [`hyperlane`](../../README.md), enabling automated Let's Encrypt, ZeroSSL, and internal PKI TLS certificate issuance and zero-downtime renewals.

## Key Features

- **Pre-HSTS Priority Ordering**: Registers `AcmeRequestHook` at `#[request_middleware(-119)]`, executing before `HstsRequestHook` (`-113`) so plaintext HTTP-01 challenges succeed even when HTTP-to-HTTPS upgrade redirection is active.
- **Zero-Future `<2ns` Fast-Reject Path**: Non-ACME requests fail the exact prefix check synchronously inside `ServerHook::try_handle_sync` with zero heap allocations, zero locks, and zero async state machine construction.
- **16-Byte SIMD Base64URL Token Validation**: Enforces strict RFC 8555 §8.3 token syntax (`43..=128` characters from `[A-Za-z0-9_-]`) via 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), and 8-byte SWAR fallback, rejecting path traversal (`..`, `/`), control characters, and malformed tokens.
- **16-Shard Dynamic & Stateless Challenge Store**: Supports static challenges, runtime `register_challenge(token, key_authorization, ttl)` / `remove_challenge(token)` / `purge_expired()`, and stateless RFC 8555 `<token>.<thumbprint>` mode via `register_thumbprint(account_thumbprint)`.
- **Pre-Baked Frozen HTTP/1.1 Wire Frames + H2/H3 Fallback**: Pre-serializes frozen `200 OK` (`Content-Type`, `Cache-Control: no-store`, `Content-Length`) GET and HEAD wire responses at registration time, alongside frozen `400`/`403`/`404`/`405` frames and full HTTP/2 and HTTP/3 fallback.
- **Enterprise Policy Controls & 32-Stripe Telemetry**: Supports domain `allowed_hosts`, `reject_unknown_tokens`, `reject_non_get_head`, `AcmeMode::Enforce` / `AcmeMode::Monitor`, and 32 cache-line-aligned (`#[repr(align(128))]`) atomic counters.

## Hook Priority

- `AcmeRequestHook`: `#[request_middleware(-119)]` (runs before `AuditHook` at `-118` and `HstsRequestHook` at `-113`).

## Usage

```rust,no_run
use std::time::Duration;
use hyperlane_plugin_acme::{AcmeConfig, AcmePlugin};

fn configure_acme() {
    let config = AcmeConfig::default()
        .with_allowed_host("example.com".to_owned())
        .with_account_thumbprint("6f1_9A2b3C4d5E6f7G8h9I0j1K2l3M4n5O6p7Q8r9S0".to_owned());
    AcmePlugin::init(config).expect("acme init");
    AcmePlugin::register_challenge(
        "EvaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA",
        "EvaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.6f1_9A2b3C4d5E6f7G8h9I0j1K2l3M4n5O6p7Q8r9S0",
        Some(Duration::from_secs(300)),
    )
    .expect("register challenge");
}
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
