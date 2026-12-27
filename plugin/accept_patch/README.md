<div align="center">

# hyperlane-plugin-accept-patch

**Zero-Allocation RFC 5789 `Accept-Patch`, `Accept-Post` & `Allow` Capability Enforcement and Advertisement Middleware Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-accept-patch)](https://crates.io/crates/hyperlane-plugin-accept-patch)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-accept-patch?style=flat-square)](https://docs.rs/hyperlane-plugin-accept-patch)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-accept-patch` is an official opt-in enterprise RFC 5789 `Accept-Patch`, Linked Data `Accept-Post`, and `Allow` capability enforcement and advertisement middleware plugin for [`hyperlane`](../../README.md). It validates inbound `PATCH` (and optional `POST`) `Content-Type` media types at wire speed, short-circuits unsupported patch formats with pre-frozen `415 Unsupported Media Type` frames carrying the route's `Accept-Patch` header per RFC 5789 §3.1, optionally answers `OPTIONS` capability discovery with pre-frozen `204 No Content` frames, and advertises pre-frozen `Accept-Patch`, `Accept-Post`, and `Allow` response headers.

## Hook Priorities

- `AcceptPatchRequestHook`: `#[request_middleware(-147)]`
- `AcceptPatchResponseHook`: `#[response_middleware(-19)]`

Both hooks remain transparent (`Status::Continue`) until [`AcceptPatchPlugin::init`] or [`AcceptPatchPlugin::init_preset`] is called.

## Features

- **16-Byte SIMD / SWAR Media-Type Enforcement**: Uses 6-instruction NEON `vqtbl1q_u8` nibble LUTs (`aarch64`), 16-byte SSE2 (`x86_64`), and SWAR scanning to validate media types and strip `; charset=...` parameters without heap allocations.
- **RFC 5789 §3.1 Frozen `415` & `204 OPTIONS` Wire Frames**: Precompiles HTTP/1.1 `415 Unsupported Media Type` (full + `HEAD`) wire frames embedding the route's `Accept-Patch` (and optional `Accept-Post`) headers alongside optional `204 No Content` `OPTIONS` discovery frames, with automatic HTTP/2 and HTTP/3 fallbacks.
- **Per-Path Policy Overrides & 256-Bit Prefilters**: Supports exact and longest-prefix segment-bounded `AcceptPatchPathRule` overrides (e.g. RFC 7396 Merge Patch on `/v1/users` vs RFC 6902 JSON Patch on `/v1/docs`), `excluded_paths` / `excluded_prefixes` with 256-bit prefilter masks, `monitor_only` audit mode, `overwrite_existing` toggle, optional `X-Accept-Patch-Action` diagnostic headers, keep-alive `Context` slot reuse, zero-future synchronous hooks, and 32-stripe cache-line-aligned atomic telemetry.
- **Built-In Enterprise Presets**: `JsonMergePatch`, `JsonPatchRfc6902`, `DualJsonPatch`, `AuditOnly`, and `Disabled`.

## License

Licensed under the [MIT License](../../LICENSE).
