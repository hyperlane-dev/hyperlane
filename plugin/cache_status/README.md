<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-cache-status logo" height="120">

# hyperlane-plugin-cache-status

**Zero-Allocation RFC 9211 `Cache-Status` Structured Response Header Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-cache-status)](https://crates.io/crates/hyperlane-plugin-cache-status)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-cache-status?style=flat-square)](https://docs.rs/hyperlane-plugin-cache-status)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-cache-status/latest/)

</div>

---

## Overview

`hyperlane-plugin-cache-status` implements the [RFC 9211 `Cache-Status` HTTP Response Header](https://www.rfc-editor.org/rfc/rfc9211.html) (RFC 8941 Structured Fields) for [`hyperlane`](../../README.md), reporting per-cache hit/forward outcomes, forward reasons, upstream status codes, remaining TTLs, storage/collapsing flags, cache keys, and diagnostic details with zero hot-path allocations.

## Key Features

- **Full RFC 9211 Structured Fields Support**: Emits `hit`, `fwd=<reason>` (`bypass`, `method`, `uri-miss`, `vary-miss`, `miss`, `request`, `stale`, `partial`), `fwd-status=<u16>`, `ttl=<i64>`, `stored`, `collapsed`, `key="<escaped>"`, and `detail="<escaped>"` with token or quoted-string cache identifiers.
- **Zero-Alloc 512-Byte `MaybeUninit` Serializer & Pre-Baked Fast Paths**: Static default policies emit precompiled frozen header slices with zero formatting; dynamic entries serialize straight into a 512-byte stack `MaybeUninit<[u8; 512]>` buffer with automatic overflow fallback only for oversized entries.
- **16-Byte NEON/SSE2 (+ 8-Byte SWAR) Sanitization & Escaping**: Accelerates RFC 8941 structured-field token validation, printable ASCII control guards, and backslash/quote escaping across `aarch64`, `x86_64`, and fallback targets.
- **Upstream Preservation, Path Rules & Auto-Derivation**: Appends cleanly to existing upstream `Cache-Status` lists when `preserve_upstream` is enabled, supports longest-prefix segment-bounded `CacheStatusPathRule` overrides and `only_on_cacheable_status`, and derives RFC 9211 parameters automatically from `X-Cache`, `Age`, and `Cache-Control` when no explicit status is recorded.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Both `CacheStatusRequestHook` (`#[request_middleware(-121)]`) and `CacheStatusResponseHook` (`#[response_middleware(-40)]`) execute synchronously via `ServerHook::try_handle_sync` with 32 cache-line-aligned atomic telemetry stripes.

## Middleware Priorities

- `CacheStatusRequestHook`: `#[request_middleware(-121)]`
- `CacheStatusResponseHook`: `#[response_middleware(-40)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
