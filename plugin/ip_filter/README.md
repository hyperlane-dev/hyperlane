<div align="center">

# hyperlane-plugin-ip-filter

**Zero-Allocation Client IP Extraction & Radix CIDR Allowlist/Denylist Plugin**

[![crates.io](https://flat.badgen.net/crates/v/hyperlane-plugin-ip-filter)](https://crates.io/crates/hyperlane-plugin-ip-filter)
[![docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-ip-filter?style=flat-square)](https://docs.rs/hyperlane-plugin-ip-filter)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-ip-filter/latest/)

</div>

---

## Overview

Opt-in request middleware (order `-125`) resolving the true client IP from `Stream::get_peer_addr` with anti-spoofing right-to-left hop peeling across trusted proxies (`X-Forwarded-For`, RFC 7239 `Forwarded`, and `X-Real-IP`), injecting `ClientIp` into Hyperlane `Context` (`ATTR_CLIENT_IP`), and enforcing zero-allocation `/8` radix-indexed IPv4/IPv6 CIDR allowlists and denylists with IPv4-mapped IPv6 canonicalization (`::ffff:a.b.c.d`) and prebuilt rejection wire responses.

This crate is a member of the [`hyperlane`](../../README.md) unified Rust 2024 workspace. All plugin crates are opt-in and transparent (`Status::Continue`) when unconfigured.

## Responsibilities & Module Layout

- `struct` / `enum` / `impl` — `IpNet`, `CidrTable`, `ClientIp`, `IpFilterConfig`, `CompiledIpFilter`, `IpFilterPlugin`, and `IpFilterHook` (`-125`)
- `fn` — Zero-allocation right-to-left proxy peeling, IPv4-mapped IPv6 canonicalization, and RFC 7239 `Forwarded` parsing

## Installation

```sh
cargo add hyperlane-plugin-ip-filter
```

## Verification

Run crate-scoped formatting, lint, and test gates from the workspace root:

```sh
cargo run -p hyperlane-cli -- fmt --check
cargo clippy -p hyperlane-plugin-ip-filter --all-features --all-targets -- -D warnings
cargo test -p hyperlane-plugin-ip-filter --all-features
```

## Documentation & Governance

- Project standards and release workflows live in [`../../.agents/skills/hyperlane/SKILL.md`](../../.agents/skills/hyperlane/SKILL.md).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
