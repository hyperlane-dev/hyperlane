<div align="center">

# hyperlane-plugin-stale-while-revalidate

**Zero-Allocation RFC 5861 `stale-while-revalidate` & `stale-if-error` `Cache-Control` Middleware Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-stale-while-revalidate)](https://crates.io/crates/hyperlane-plugin-stale-while-revalidate)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-stale-while-revalidate?style=flat-square)](https://docs.rs/hyperlane-plugin-stale-while-revalidate)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-stale-while-revalidate` is an official opt-in enterprise RFC 5861 `stale-while-revalidate` / `stale-if-error` and RFC 9111 `Cache-Control` directive compiler and middleware plugin for [`hyperlane`](../../README.md). It precompiles structured cache directives into zero-allocation header strings, inspects existing `Cache-Control` headers with 16-byte NEON/SSE2 and 8-byte SWAR scanning to honor `no-store`, `no-cache`, and `private` guards, merges missing RFC 5861 directives onto existing headers via a 512-byte stack buffer, and supports segment-bounded path rules, case-insensitive extension rules, configurable status-code bitmasks, `Set-Cookie`/`Authorization` guards, audit-only mode, and 32-stripe cache-line-aligned atomic telemetry.

## Hook Priorities

- `StaleWhileRevalidateRequestHook`: `#[request_middleware(-151)]`
- `StaleWhileRevalidateResponseHook`: `#[response_middleware(-15)]`

Both hooks remain transparent (`Status::Continue`) until [`StaleWhileRevalidatePlugin::init`] or [`StaleWhileRevalidatePlugin::init_preset`] is called.

## Features

- **Structured RFC 5861 + RFC 9111 Compiler**: Precompiles `public`/`private`, `max-age`, `s-maxage`, `stale-while-revalidate`, `stale-if-error`, `immutable`, `must-revalidate`, and `no-transform` into frozen zero-allocation strings and extension suffixes.
- **16-Byte SIMD / SWAR `Cache-Control` Inspection & 512-Byte Stack Merging**: Detects `no-store`, `no-cache`, `private`, `stale-while-revalidate`, and `stale-if-error` in a single pass and merges missing directives without intermediate heap allocations.
- **Path & Extension Routing with 256-Bit Prefilters**: Evaluates `excluded_paths`/`excluded_prefixes`, exact and longest-prefix segment-bounded `SwrPathRule` overrides, and case-insensitive `SwrExtensionRule` rules with 256-bit prefilter masks.
- **Safety & Sensitivity Controls**: Safe-method bitmask (`GET`/`HEAD` default), configurable O(1) status-code bitmask, `Set-Cookie` and `Authorization` bypass guards, `Merge` / `Overwrite` / `SkipIfPresent` policies, optional `X-SWR-Rule` and `X-SWR-Action` diagnostic headers, keep-alive `StaleWhileRevalidateSummary` slot reuse, zero-future synchronous hooks, 5 enterprise presets (`StaticAssets`, `ApiEdgeCache`, `CdnOriginShield`, `AuditOnly`, `Disabled`), and 32-stripe atomic telemetry.

## License

Licensed under the [MIT License](../../LICENSE).
