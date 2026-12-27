<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-origin-shield logo" height="120">

# hyperlane-plugin-origin-shield

**Zero-Overhead CDN Origin Shielding & Direct-to-Origin Bypass Protection for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-origin-shield)](https://crates.io/crates/hyperlane-plugin-origin-shield)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-origin-shield?style=flat-square)](https://docs.rs/hyperlane-plugin-origin-shield)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-origin-shield/latest/)

</div>

---

## Overview

`hyperlane-plugin-origin-shield` protects backend origin servers from direct-to-origin bypass attacks (skipping Cloudflare, Fastly, AWS CloudFront, or Akamai WAF and rate-limiting layers) with zero-future synchronous hot paths (`#[request_middleware(-169)]` and `#[response_middleware(-76)]`).

## Key Capabilities

- **O(1) DIR-16 IPv4 & Binary-Search IPv6 CIDR Gate**: Precompiled 65,536-entry DIR-16 table for `/0`–`/16` IPv4 prefixes with sorted disjoint interval buckets for `/17`–`/32`, sorted binary-search IPv6 intervals, automatic `::ffff:a.b.c.d` IPv4-mapped IPv6 normalization, and configurable `allow_loopback` support for local health probes.
- **Constant-Time Dual-Key Edge Secret & HMAC-SHA256 Anti-Replay**: Full-length XOR-accumulate constant-time comparison with zero-downtime `primary_secret` + `secondary_secret` rotation, plus optional `HMAC-SHA256` timestamped signature mode (`t=<unix_secs>,v1=<hex>`) with configurable `clock_skew_secs`.
- **Flexible Modes & Per-Route Overrides**: `CidrOnly`, `SecretOnly`, `CidrAndSecret` (defense-in-depth default), `CidrOrSecret`, and `Exempt`, with segment-bounded per-route rules accelerated by a 256-bit first-byte prefilter mask.
- **Enforcement & Response Hygiene**: `Block` (`403`, stealth `404`/`444`, or custom `4xx`/`5xx`) using pre-frozen HTTP/1.1 full and `HEAD` wire frames with HTTP/2 and HTTP/3 fallback, `TagOnly`, `monitor_only` dry-run auditing, secret-header stripping before downstream handlers, internal origin response header scrubbing, and optional `X-Origin-Shield` diagnostic header emission.
- **Enterprise Presets & Lock-Free Telemetry**: Five built-in presets (`cloudflare_strict_dual_gate`, `aws_cloudfront_secret_rotation`, `fastly_edge_cidr_and_hmac`, `stealth_404_origin_lock`, `monitor_audit`), keep-alive summary slot reuse, and 32-stripe cache-line-aligned atomic counters.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
