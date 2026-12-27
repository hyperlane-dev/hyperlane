<div align="center">

# hyperlane-plugin-path-traversal-guard

**Zero-Allocation OWASP Path Traversal, Directory Escape & URL Smuggling Guard Middleware**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-path-traversal-guard)](https://crates.io/crates/hyperlane-plugin-path-traversal-guard)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-path-traversal-guard?style=flat-square)](https://docs.rs/hyperlane-plugin-path-traversal-guard)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-path-traversal-guard` is an official opt-in OWASP security middleware plugin for [`hyperlane`](../../README.md). It protects HTTP services against directory escape, dot-segment traversal, double-percent encoding, backslash traversal, overlong UTF-8 slash/dot smuggling, NUL/control-byte injection, Tomcat/Spring `..;/` semicolon matrix-parameter smuggling, double-slash bypasses, and excessive path depth. Clean ASCII paths pass in `O(N/16)` with zero heap allocations via a single-pass 16-byte NEON/SSE2 (+ 8-byte SWAR) prefilter.

## Hook Priorities

- `PathTraversalGuardRequestHook`: `#[request_middleware(-141)]`
- `PathTraversalGuardResponseHook`: `#[response_middleware(-25)]`

Both hooks remain transparent (`Status::Continue`) until [`PathTraversalGuardPlugin::init`] is called.

## Features

- **O(N/16) SIMD Clean-Path Prefilter**: 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), and 8-byte SWAR scanning validates clean ASCII paths, counts segment depth, and detects `//` in a single allocation-free pass.
- **Deep OWASP Smuggling Detector**: Catches literal `..` segments, single- and double-percent-encoded dot-segments (`%2e%2e`, `%252e%252e`, `..%2f`), backslashes (`\`, `%5c`, `%255c`), overlong UTF-8 sequences (`%c0%af`, `%c0%ae`, `%e0%80%af`, `%f0%80%80%af`), NUL and control characters (`\0`, `%00`, `< 0x20`, `0x7F`), semicolon path-parameter smuggling (`..;/`), double slashes, and excessive segment depth.
- **Enterprise Policy Controls & Presets**: Ships with `StrictEdge`, `ApiStandard`, `AuditOnly`, and `Disabled` presets, segment-bounded `PathTraversalPathRule` exact/prefix overrides, `monitor_only` audit mode, frozen HTTP/1.1 `400 Bad Request` and `403 Forbidden` wire frames (full + `HEAD`) with HTTP/2/HTTP/3 fallbacks, optional `X-Path-Guard` diagnostic response headers, keep-alive `Context` slot reuse, and 32-stripe cache-line-aligned atomic telemetry.

## License

Licensed under the [MIT License](../../LICENSE).
