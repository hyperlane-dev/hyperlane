<div align="center">

# hyperlane-plugin-proxy-protocol

**Zero-Allocation HAProxy PROXY Protocol v1/v2 & Trusted-Proxy Client IP Attribution Plugin for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-proxy-protocol)](https://crates.io/crates/hyperlane-plugin-proxy-protocol)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-proxy-protocol?style=flat-square)](https://docs.rs/hyperlane-plugin-proxy-protocol)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-proxy-protocol` provides zero-allocation HAProxy PROXY Protocol v1 (ASCII) and v2 (binary) parsing, Castagnoli CRC32C verification, TLV extension decoding (`ALPN`, `AUTHORITY`, `SSL`, `NETNS`, `NOOP`), compact IPv4 `u32` / IPv6 `u128` trusted-proxy CIDR validation, and anti-spoofing RFC 7239 `Forwarded` / `X-Forwarded-For` / `X-Real-IP` client IP attribution for [`hyperlane`](../../README.md).

## Hook Priority

- **Request Middleware (`ProxyProtocolHook`)**: `-128` (runs immediately after `hyperlane-plugin-tracing` at `-130` and before `hyperlane-plugin-ip-filter` at `-125`, `hyperlane-plugin-logger` at `-120`, and `hyperlane-plugin-rate-limit` at `-95`).
- **Opt-In Transparency**: Uninitialized hooks return `Status::Continue` synchronously with zero overhead.

## Capabilities

- **Zero-Alloc PROXY v2 Binary Parser**: 12-byte magic signature check, version/command/family/transport bitfield decoding, IPv4/IPv6/Unix address extraction, TLV extension parsing (`PP2_TYPE_ALPN`, `PP2_TYPE_AUTHORITY`, `PP2_TYPE_SSL` + sub-TLVs, `PP2_TYPE_CRC32C`, `PP2_TYPE_NETNS`, `PP2_TYPE_NOOP`), and Castagnoli CRC32C verification.
- **Zero-Alloc PROXY v1 ASCII Parser**: Strict 107-byte HAProxy bounds check for `PROXY TCP4/TCP6/UNKNOWN ... \r\n` with stack-only IPv4/IPv6/port decoding.
- **Trusted-Proxy CIDR Prefix-Mask Table**: Cache-resident IPv4 `u32` and IPv6 `u128` prefix-mask validation with IPv4-mapped IPv6 canonicalization.
- **Anti-Spoofing Middleware**: Right-to-left proxy peeling over `Forwarded`, `X-Forwarded-For`, and `X-Real-IP` only when the direct transport peer belongs to a configured trusted proxy CIDR; attaches `ProxyClientInfo` to `Context`, optional strict rejection with prebuilt HTTP/1.1 `400`/`403` wire responses and H2/H3/HEAD-safe fallback.
- **Lock-Free Telemetry**: `#[repr(align(128))]` cache-line-aligned atomic counters (`v1_parsed`, `v2_parsed`, `forwarded_resolved`, `untrusted_ignored`, `rejected_malformed`).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
