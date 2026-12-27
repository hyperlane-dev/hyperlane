<div align="center">

# hyperlane-plugin-ssrf-guard

**Zero-Allocation OWASP SSRF & Cloud Metadata Protection Middleware Plugin**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-ssrf-guard)](https://crates.io/crates/hyperlane-plugin-ssrf-guard)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-ssrf-guard?style=flat-square)](https://docs.rs/hyperlane-plugin-ssrf-guard)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

## Overview

`hyperlane-plugin-ssrf-guard` is an official opt-in OWASP SSRF (Server-Side Request Forgery) and cloud metadata protection middleware plugin for [`hyperlane`](../../README.md). It inspects URL-bearing query parameters and request headers in a single allocation-free pass and provides standalone `validate_target_url` / `inspect_url` validators that downstream services can invoke before outbound fetches.

## Hook Priorities

- `SsrfGuardRequestHook`: `#[request_middleware(-144)]`
- `SsrfGuardResponseHook`: `#[response_middleware(-22)]`

Both hooks remain transparent (`Status::Continue`) until [`SsrfGuardPlugin::init`] is called.

## Features

- **16-Byte SIMD / 8-Byte SWAR URL Prefilter**: Single-pass NEON (`aarch64`), SSE2 (`x86_64`), and SWAR scanning rejects CRLF, control bytes, NUL bytes, whitespace, and backslash smuggling at wire speed.
- **Anti-Obfuscation IPv4 & IPv6 Classifier**: Detects dotted-quad, decimal integer (`2130706433`), hexadecimal (`0x7f000001`), octal (`0177.0.0.1`), and shorthand (`127.1`) IPv4 encodings alongside IPv6 loopback (`::1`), IPv4-mapped (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:7f00:1`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), RFC 1918, RFC 6598 CGNAT, link-local, ULA, unspecified, multicast, and reserved ranges.
- **Cloud Metadata & Smuggling Defense**: Blocks AWS/GCP/Azure/Alibaba/Tencent IMDS hostnames and IPs (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`, `instance-data`, `metadata.azure.internal`, `metadata.tencentyun.com`), non-HTTP(S) schemes (`file:`, `gopher:`, `dict:`, `ftp:`, `ldap:`, `javascript:`, `data:`), and URL userinfo spoofing (`http://allowed.com@169.254.169.254`).
- **Enterprise Policy Controls & Presets**: Ships with `StrictCloudEdge`, `WebhookStandard`, `InternalMesh`, `AuditOnly`, and `Disabled` presets, exact/wildcard `allowed_hosts` and `blocked_hosts`, `allowed_ports`, `SsrfGuardPathRule` per-path overrides, 256-bit prefix prefilters, `monitor_only` mode, frozen HTTP/1.1 `400`/`403` wire frames (full + `HEAD`) with HTTP/2/HTTP/3 fallbacks, optional `X-SSRF-Guard` diagnostic response headers, keep-alive `Context` slot reuse, and 32-stripe atomic telemetry.

## License

Licensed under the [MIT License](../../LICENSE).
