<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-payload-encrypt logo" height="120">

# hyperlane-plugin-payload-encrypt

**Zero-Dependency Application-Layer HTTP Payload AEAD Encryption & Decryption Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-payload-encrypt)](https://crates.io/crates/hyperlane-plugin-payload-encrypt)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-payload-encrypt?style=flat-square)](https://docs.rs/hyperlane-plugin-payload-encrypt)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-payload-encrypt/latest/)

</div>

---

## Overview

`hyperlane-plugin-payload-encrypt` provides transparent end-to-end application-layer HTTP payload confidentiality, integrity, and anti-replay protection using pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD on zero-future synchronous hooks (`#[request_middleware(-177)]` and `#[response_middleware(-85)]`).

## Key Capabilities

- **Zero-Dependency RFC 8439 ChaCha20-Poly1305 AEAD**: Pure-Rust constant-time ChaCha20 stream cipher and 130-bit Poly1305 authenticator verified against RFC 8439 standard test vectors, with streaming zero-allocation AAD binding over HTTP method, path, and an optional tenant header.
- **Zero-Downtime Key-ID (`kid`) Rotation Ring**: Active encryption key plus unlimited grace decryption keys; incoming requests decrypt seamlessly across active and grace keys while outbound responses always seal under the active key.
- **SIMD/SWAR Envelope Parsing & Dual Wire Modes**: Fast NEON/SSE2 (+ 8-byte SWAR) parsing of `X-Payload-Enc: v1;kid=<id>;alg=chacha20poly1305` and `X-Payload-Nonce`, supporting both zero-overhead `Binary` and RFC 4648 `Base64Url` wire encodings.
- **32-Shard Sliding-Window Replay-Nonce Guard**: Cache-line-isolated 32-shard anti-replay ring rejecting replayed `(kid, nonce)` pairs with `401 Unauthorized` and strict `max_ciphertext_bytes` (`413 Payload Too Large`) enforcement.
- **Route Governance, Modes & Presets**: Segment-bounded protected and exempt route rules accelerated by 256-bit prefilter masks, `RequireEncrypted`/`Opportunistic`/`EncryptResponseOnly`/`MonitorOnly` modes, frozen HTTP/1.1 `400`/`401`/`413`/`422` full and `HEAD` wire frames with HTTP/2 and HTTP/3 fallback, keep-alive summary slot reuse, five enterprise presets (`pci_strict`, `key_rotation_grace`, `response_seal_only`, `opportunistic_gateway`, `monitor_audit`), and 32-stripe atomic telemetry.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
