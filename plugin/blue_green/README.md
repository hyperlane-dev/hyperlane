<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-blue-green logo" height="120">

# hyperlane-plugin-blue-green

**Lock-Free Blue/Green Deployment Router & Instant Zero-Downtime Cutover Governor for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-blue-green)](https://crates.io/crates/hyperlane-plugin-blue-green)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-blue-green?style=flat-square)](https://docs.rs/hyperlane-plugin-blue-green)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugins Index](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-blue-green/latest/)

</div>

---

## Overview

`hyperlane-plugin-blue-green` is an opt-in, zero-future synchronous (`#[request_middleware(-176)]` and `#[response_middleware(-84)]`) deployment traffic governor for Hyperlane. It coordinates zero-downtime Blue/Green cutovers, gradual sticky cohort ramps, authorized internal previews, and automatic 5xx error-rate rollbacks without locks on the request hot path.

## Key Capabilities

- **Lock-Free Atomic Cutover & Rollback**: `AtomicU8` active slot, `AtomicU64` monotonic epoch, `AtomicU16` gradual ramp/drain weight (`0..=10_000` bps), and cooldown-guarded `cutover()`, `rollback()`, `switch_to()`, and emergency force variants.
- **Anti-Spoofing Preview Overrides**: SIMD/SWAR header (`X-Deployment-Slot`) and cookie (`hl_slot`) scanning gated by an O(1) DIR-16 IPv4 + binary-search IPv6 trusted-CIDR table, loopback support, and constant-time preview-token validation.
- **Deterministic Sticky Cohort Ramp**: Single-shot `XxHash3_64` Lemire fast-range bucketing keyed by tenant/session header, cookie, or stack-formatted peer IP during gradual transitions.
- **Automatic Rolling 5xx Rollback**: Lock-free rolling window monitors downstream `5xx` responses and automatically flips traffic back to the previous healthy slot when both minimum sample count and basis-point error thresholds are exceeded.
- **Per-Route Pins, Pool Injection & Stickiness**: 256-bit prefiltered segment-bounded route pins (`Blue`, `Green`, `ActiveOnly`, `Bypass`), downstream `X-Target-Pool` / `X-Deployment-Color` injection, response `X-Served-By-Slot` / precompiled `Set-Cookie` / `Vary` merging, `monitor_only` dry-run mode, keep-alive summary slot reuse, 5 enterprise presets, and 32-stripe 128-byte-aligned atomic telemetry.

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
