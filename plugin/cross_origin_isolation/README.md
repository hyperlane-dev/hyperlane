<div align="center">

# hyperlane-plugin-cross-origin-isolation

**Zero-Allocation W3C/WHATWG `COOP` · `COEP` · `CORP` · `Origin-Agent-Cluster` Cross-Origin Isolation Middleware**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-cross-origin-isolation)](https://crates.io/crates/hyperlane-plugin-cross-origin-isolation)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-cross-origin-isolation?style=flat-square)](https://docs.rs/hyperlane-plugin-cross-origin-isolation)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-cross-origin-isolation` is an official opt-in browser security isolation middleware plugin for [`hyperlane`](../../README.md). It implements full W3C / WHATWG Cross-Origin Isolation headers — `Cross-Origin-Opener-Policy` (COOP), `Cross-Origin-Embedder-Policy` (COEP), `Cross-Origin-Resource-Policy` (CORP), `Origin-Agent-Cluster`, and `-Report-Only` audit headers with `report-to` endpoint parameters — using compile-time frozen header values, 16-byte NEON/SSE2 and 8-byte SWAR RFC 7230 endpoint token validation, exact and segment-bounded prefix path rules, fast HTML `Content-Type` gating, keep-alive `Context` slot reuse, zero-future synchronous hooks, and 32-stripe cache-line-aligned atomic telemetry.

## Hook Priorities

- `CrossOriginIsolationRequestHook`: `#[request_middleware(-133)]`
- `CrossOriginIsolationResponseHook`: `#[response_middleware(-33)]`

Both hooks remain transparent (`Status::Continue`) until [`CrossOriginIsolationPlugin::init`] is called.

## Features

- **Full COOP / COEP / CORP / `Origin-Agent-Cluster` Matrix**: Supports `unsafe-none`, `same-origin-allow-popups`, `same-origin`, and `noopener-allow-popups` for COOP; `unsafe-none`, `require-corp`, and `credentialless` for COEP; `same-site`, `same-origin`, and `cross-origin` for CORP; and `?1` for `Origin-Agent-Cluster`.
- **Report-Only & `report-to` Telemetry**: Supports `Cross-Origin-Opener-Policy-Report-Only` and `Cross-Origin-Embedder-Policy-Report-Only` with SIMD-validated RFC 7230 `report-to="<endpoint>"` parameters pre-formatted once at compile time.
- **Built-In Presets**: Ships with `StrictSabIsolation`, `CredentiallessIsolation`, `ReportOnlyAudit`, and `Disabled` presets for rapid `SharedArrayBuffer` / high-resolution timer enablement and safe rollouts.
- **Zero-Allocation Hot Path**: Pre-allocates frozen header strings and `Context` attribute slots, supports `only_on_html` document gating and `skip_if_present`, and records lock-free 32-stripe atomic telemetry.

## License

Licensed under the [MIT License](../../LICENSE).
