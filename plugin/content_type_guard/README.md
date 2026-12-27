<div align="center">

# hyperlane-plugin-content-type-guard

**Zero-Allocation RFC 9110 `Content-Type` Media-Type & Charset Enforcement + `X-Content-Type-Options: nosniff` Middleware**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-content-type-guard)](https://crates.io/crates/hyperlane-plugin-content-type-guard)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-content-type-guard?style=flat-square)](https://docs.rs/hyperlane-plugin-content-type-guard)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-content-type-guard` is an official opt-in HTTP security and contract-enforcement middleware plugin for [`hyperlane`](../../README.md). It validates incoming RFC 9110 `Content-Type` media types (`type/subtype` and wildcard `type/*`) and optional required charsets on body-bearing requests, emits frozen HTTP/1.1 `415 Unsupported Media Type` wire frames (with optional `Accept-Post` / `Accept-Patch` hints and HTTP/2/HTTP/3/HEAD fallbacks), and injects `X-Content-Type-Options: nosniff` plus optional fallback response `Content-Type` headers using 16-byte NEON/SSE2 and 8-byte SWAR stack parsing, segment-bounded path rules, keep-alive `Context` slot reuse, zero-future synchronous hooks, and 32-stripe cache-line-aligned atomic telemetry.

## Hook Priorities

- `ContentTypeGuardRequestHook`: `#[request_middleware(-136)]`
- `ContentTypeGuardResponseHook`: `#[response_middleware(-30)]`

Both hooks remain transparent (`Status::Continue`) until [`ContentTypeGuardPlugin::init`] is called.

## Features

- **Strict RFC 9110 Media-Type & Charset Enforcement**: Enforces allowed and denied MIME media types (supporting exact `type/subtype` and wildcard `type/*`), optional required `charset` (such as `utf-8`), configurable method bitmasks, `allow_empty_body` bypass, and `reject_malformed` syntax validation.
- **SIMD Zero-Allocation Parser**: Parses and ASCII-lowercases `type/subtype; charset=...; boundary=...` directly on a 256-byte stack buffer using 16-byte NEON/SSE2 and 8-byte SWAR RFC 9110 `tchar` validation with zero per-request heap allocation.
- **Frozen `415 Unsupported Media Type` Wire Frames & `nosniff` Protection**: Pre-serializes complete HTTP/1.1 `415` full and `HEAD` responses with `Accept-Post` / `Accept-Patch` hints at compile time, falls back cleanly on HTTP/2 and HTTP/3, and emits `X-Content-Type-Options: nosniff` and optional default `Content-Type` on outgoing responses.
- **Built-In Presets & Striped Telemetry**: Ships with `JsonApiStrict`, `WebFormAndJson`, `NoSniffOnly`, and `Disabled` presets, exact and segment-bounded prefix path overrides, keep-alive `Context` attribute slot reuse, and 32-stripe cache-line-aligned atomic telemetry.

## License

Licensed under the [MIT License](../../LICENSE).
