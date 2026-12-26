<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane HTTP Digest Plugin logo" height="120">

# hyperlane-plugin-http-digest

**Zero-Allocation RFC 9530 HTTP Digest Fields Verification & Signing Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-http-digest)](https://crates.io/crates/hyperlane-plugin-http-digest)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-http-digest?style=flat-square)](https://docs.rs/hyperlane-plugin-http-digest)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md)

</div>

---

## Overview

`hyperlane-plugin-http-digest` implements **RFC 9530 HTTP Digest Fields** (`Content-Digest`, `Repr-Digest`, `Want-Content-Digest`, `Want-Repr-Digest`) with RFC 8941 Structured Fields parsing and zero-allocation formatting for [`hyperlane`](../../README.md):

- **Hardware-Accelerated SHA-256 & SHA-512**: Computes digests via `ring::digest` (SHA-NI / ARMv8-SHA2) with stack-allocated `MaybeUninit` Base64 encoding (`44B` for `sha-256`, `88B` for `sha-512`) and constant-time comparison.
- **RFC 8941 Structured Dictionary Parser & Preference Negotiation**: Parses `Content-Digest`/`Repr-Digest` byte-sequence dictionaries (`sha-256=:...:`, `sha-512=:...:`) and negotiates response algorithms from `Want-Content-Digest`/`Want-Repr-Digest` priority weights (`0..=10`).
- **Flexible Request Verification Policies**: Supports `RequireMutating`, `RequireAll`, `RequirePrefixes`, and `VerifyIfPresent` with `Reject400`, `Reject401`, or `Monitor` failure actions, `max_body_bytes` caps, and path/method exclusions.
- **Zero-Future Fast Paths & 32-Stripe Telemetry**: `ServerHook::try_handle_sync` executes without allocating a future for request verification and response signing, tracking `verified`, `failed`, `missing_rejected`, `signed`, `skipped`, and `monitored` across 32 cache-line-aligned (`#[repr(align(128))]`) atomic stripes.

## Hook Priorities

- `HttpDigestRequestHook`: `#[request_middleware(-82)]` (runs after `SessionRequestHook` at `-85` and before `CacheRequestHook` at `-80`).
- `HttpDigestResponseHook`: `#[response_middleware(-66)]` (runs after `FeatureFlagsResponseHook` at `-67` and before `CacheResponseHook` at `-65`).

## Quick Start

```rust
use hyperlane_plugin_http_digest::*;

let config: HttpDigestConfig = HttpDigestConfig::default()
    .with_request_policy(RequestDigestPolicy::RequireMutating)
    .with_failure_action(DigestFailureAction::Reject400)
    .with_response_signing(ResponseSigningPolicy::Sha256);

HttpDigestPlugin::init(config)?;
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
