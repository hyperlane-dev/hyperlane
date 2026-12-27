<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-cbor-codec logo" height="120">

# hyperlane-plugin-cbor-codec

**Zero-Dependency RFC 8949 CBOR Content-Negotiation, Streaming Validator & CBOR <-> JSON Bridge for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-cbor-codec)](https://crates.io/crates/hyperlane-plugin-cbor-codec)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-cbor-codec?style=flat-square)](https://docs.rs/hyperlane-plugin-cbor-codec)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-cbor-codec/latest/)

</div>

---

## Overview

`hyperlane-plugin-cbor-codec` provides zero-dependency RFC 8949 Concise Binary Object Representation (CBOR) content negotiation, streaming structural DoS validation, canonical deterministic encoding verification, and lossless CBOR <-> JSON HTTP body transcoding with zero-future synchronous hot paths (`#[request_middleware(-174)]` and `#[response_middleware(-82)]`).

## Key Capabilities

- **Zero-Alloc NEON/SSE2/SWAR Media-Type & Accept Negotiation**: Detects `application/cbor`, `+cbor` structured suffixes, `application/json`, and `+json` suffixes, and negotiates RFC 9110 `Accept` quality factors (`q=0..=1000` fixed-point `u16`) with automatic `Vary: Accept` merging and optional strict `406 Not Acceptable` enforcement.
- **Iterative Streaming RFC 8949 Structural Validator & DoS Guard**: Validates major types 0–7 without recursion, enforcing `max_depth`, `max_items`, `max_body_bytes`, strict UTF-8 text strings, definite-length / minimal-integer deterministic encoding (RFC 8949 §4.2), per-map duplicate-key rejection, trailing-byte rejection, and semantic tag allowlist/denylist policies.
- **Lossless Stack-Assisted CBOR <-> JSON Transcoding**: Transparently converts inbound CBOR request bodies to JSON for existing JSON handlers and encodes outbound JSON responses back to deterministic CBOR when the client negotiates `Accept: application/cbor`, updating `Content-Type` and `Content-Length`.
- **Route Overrides, Frozen Wire Frames & Telemetry**: Segment-bounded per-route overrides accelerated by a 256-bit first-byte prefix mask, pre-frozen HTTP/1.1 `400`/`413`/`415`/`406` full and `HEAD` rejection wire frames with HTTP/2 and HTTP/3 fallback, `X-Cbor-Codec` diagnostic headers, `monitor_only` mode, keep-alive summary slot reuse, five enterprise presets (`strict_iot`, `api_bridge`, `canonical_deterministic`, `passthrough_validate`, `monitor_audit`), and 32-stripe cache-line-aligned atomic telemetry.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
