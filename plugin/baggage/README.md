<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-baggage logo" height="120">

# hyperlane-plugin-baggage

**W3C Baggage Distributed Context Propagation Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-baggage)](https://crates.io/crates/hyperlane-plugin-baggage)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-baggage?style=flat-square)](https://docs.rs/hyperlane-plugin-baggage)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-baggage/latest/)

</div>

---

## Overview

`hyperlane-plugin-baggage` implements **W3C Baggage** (`baggage` HTTP header) distributed context parsing, validation, filtering, mutation, and propagation for [`hyperlane`](../../README.md):

- **SIMD + SWAR Validation**: Validates RFC 7230 key tokens, W3C `baggage-octet` values, and `%XX` percent-encoding with 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), and 8-byte SWAR fallbacks.
- **Zero-Future Sync Fast Paths & Frozen H1.1 Reject**: Registers `BaggageRequestHook` at `#[request_middleware(-129)]` (right after `TracingRequestHook` at `-130`) and `BaggageResponseHook` at `#[response_middleware(-36)]`, both implementing `ServerHook::try_handle_sync` with keep-alive `Context` slot reuse and pre-baked frozen HTTP/1.1 `400 Bad Request` wire bytes (with HTTP/2, HTTP/3, and `HEAD`-safe fallback) in `BaggageMode::Enforce`.
- **512-Byte Stack Serializer & Policy Controls**: Supports configurable `max_members` (default 180), `max_bytes` (default 8192), `max_key_len`, `max_value_len`, key `allowlist` / `denylist`, `strip_properties`, static default entries, response echoing, dynamic `Context` helpers (`get_baggage`, `set_baggage`, `remove_baggage`, `format_baggage_header`), and 32-stripe `#[repr(align(128))]` atomic telemetry.

## Middleware Priorities

- `BaggageRequestHook`: `#[request_middleware(-129)]`
- `BaggageResponseHook`: `#[response_middleware(-36)]`

## Verification

```sh
cargo clippy -p hyperlane-plugin-baggage --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-baggage --all-features
```

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
