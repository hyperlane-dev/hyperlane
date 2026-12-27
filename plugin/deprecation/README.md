<div align="center">

# hyperlane-plugin-deprecation

**Zero-Allocation RFC 9745 `Deprecation` · RFC 8594 `Sunset` · RFC 8288 `Link` API Lifecycle Governance Middleware**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-deprecation)](https://crates.io/crates/hyperlane-plugin-deprecation)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-deprecation?style=flat-square)](https://docs.rs/hyperlane-plugin-deprecation)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-deprecation` is an official opt-in API lifecycle governance middleware plugin for [`hyperlane`](../../README.md). It implements **RFC 9745** (`Deprecation: @<unix_ts>`), **RFC 8594** (`Sunset: <IMF-fixdate>`), and **RFC 8288** (`Link` with `rel="deprecation"`, `rel="sunset"`, and `rel="successor-version"`) with compile-time frozen headers, frozen HTTP/1.1 `410 Gone` wire enforcement for past-sunset endpoints, 16-byte NEON/SSE2 and 8-byte SWAR URL/header validation, 512-byte stack `Link` merging, dynamic per-request `Context` marking, zero-future synchronous fast paths, and 32-stripe cache-line-aligned atomic telemetry.

## Hook Priorities

- `DeprecationRequestHook`: `#[request_middleware(-127)]`
- `DeprecationResponseHook`: `#[response_middleware(-37)]`

Both hooks remain transparent (`Status::Continue`) until [`DeprecationPlugin::init`] is called (except when dynamic per-request marking via [`DeprecationPlugin::mark_deprecated`] or [`DeprecationPlugin::mark_sunset`] is applied).

## Features

- **RFC 9745 Structured Date `Deprecation`**: Pre-formats `@<unix_ts>` once at configuration compile time with zero hot-path formatting overhead.
- **RFC 8594 IMF-Fixdate `Sunset` & `410 Gone` Enforcement**: Pre-formats exact 29-byte RFC 9110 IMF-fixdate strings at compile time and optionally terminates past-sunset requests with frozen HTTP/1.1 `410 Gone` wire frames (with `HEAD`-aware header-only frames and HTTP/2/HTTP/3 fallback).
- **RFC 8288 `Link` Governance & 512-Byte Stack Merge**: Supports `rel="deprecation"`, `rel="sunset"`, and `rel="successor-version"` (`replacement_path`), merging safely with existing `Link` headers on the stack when `preserve_existing_link` is enabled.
- **SIMD Validation & Dynamic `Context` APIs**: Validates link URIs and header values with 16-byte NEON/SSE2 (and 8-byte SWAR fallback) against CRLF and control injection, and exposes `DeprecationPlugin::mark_deprecated` and `DeprecationPlugin::mark_sunset` for runtime endpoint marking.

## License

Licensed under the [MIT License](../../LICENSE).
