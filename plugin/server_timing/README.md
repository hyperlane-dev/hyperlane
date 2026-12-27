<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="Hyperlane logo" height="120">

# hyperlane-plugin-server-timing

**Zero-Allocation Hot-Path W3C Server Timing Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-server-timing)](https://crates.io/crates/hyperlane-plugin-server-timing)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-server-timing?style=flat-square)](https://docs.rs/hyperlane-plugin-server-timing)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-server-timing` implements the **W3C Server Timing** specification (`Server-Timing` and optional `Timing-Allow-Origin` response headers) for Hyperlane applications. It captures a monotonic start timestamp on request entry, allows route handlers and downstream middleware to record up to `max_metrics` custom stage timings or durationless markers, validates RFC 7230 metric names and descriptions using 16-byte NEON/SSE2 (8-byte SWAR fallback) routines, formats fixed-point fractional milliseconds directly into an uninitialized stack buffer with zero `format!` or float-formatter overhead, reuses keep-alive `Context` slots in place, and aggregates 32-stripe cache-line-aligned atomic telemetry.

## Key Capabilities

- **Full W3C Server Timing Emission**: Emits canonical `Server-Timing` headers combining automatic total request duration (`total;dur=...`) with custom stage entries (`name`, `name;dur=...`, `name;desc="..."`, `name;dur=...;desc="..."`) plus optional frozen `Timing-Allow-Origin` headers.
- **Fixed-Point Stack `MaybeUninit` Formatting**: Formats microsecond durations into fractional milliseconds (`0..=3` decimal digits) using a 2-digit decimal lookup table directly into a 512-byte stack `MaybeUninit` buffer without `format!` or floating-point formatting.
- **16-Byte NEON/SSE2 & 8-Byte SWAR Validation**: Validates RFC 7230 `tchar` metric tokens and scans description strings for quotes, backslashes, and control bytes using 16-byte SIMD (with 8-byte SWAR fallback), automatically quoting and escaping descriptions when required.
- **Replace vs AppendExisting Merging**: Supports replacing existing `Server-Timing` headers or appending formatted metrics in place to upstream `Server-Timing` headers.
- **Path Filtering & Client Opt-In Gating**: Supports segment-bounded `included_prefixes`, `excluded_paths` (linear scan up to 8 entries, `XxHash3_64` above), `excluded_prefixes`, and optional client opt-in header gating (for example `x-server-timing-debug: 1`).
- **Keep-Alive `Context` Reuse & Zero-Future Sync Hooks**: Reuses `ServerTimingState` in place via `Arc::get_mut` across keep-alive connections and executes both `ServerTimingRequestHook` (`#[request_middleware(-134)]`) and `ServerTimingResponseHook` (`#[response_middleware(-32)]`) synchronously via `ServerHook::try_handle_sync`.
- **Presets & 32-Stripe Telemetry**: Ships with `TotalOnly`, `DetailedWithOrigin`, `InternalOnly`, and `Disabled` presets alongside 32 `#[repr(align(128))]` cache-line-isolated atomic telemetry stripes.

## Middleware Priorities

- `ServerTimingRequestHook`: `#[request_middleware(-134)]` (runs earliest in the request pipeline so total request timing encompasses downstream middleware and route execution)
- `ServerTimingResponseHook`: `#[response_middleware(-32)]` (runs late in the response pipeline after handlers and upstream middleware finish recording custom stages)

## License

MIT — see [LICENSE](../../LICENSE).
