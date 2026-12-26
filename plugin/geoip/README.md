<div align="center">

# hyperlane-plugin-geoip

**Zero-Allocation Hot-Path IPv4/IPv6 CIDR GeoIP & ASN Policy + Enrichment Engine for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-geoip)](https://crates.io/crates/hyperlane-plugin-geoip)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-geoip?style=flat-square)](https://docs.rs/hyperlane-plugin-geoip)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

</div>

---

## Overview

`hyperlane-plugin-geoip` provides a production-grade, zero-allocation hot-path GeoIP and ASN policy enforcement and enrichment engine for Hyperlane:

- **DIR-16 IPv4 Fast Root & Compressed IPv6 Radix Table**: Maps IPv4 and IPv6 CIDRs with longest-prefix-match (LPM) priority to compact `u16` `GeoRecord` entries (`country`, `continent`, `asn`, `flags`) with zero heap allocations on lookup and automatic IPv4-mapped IPv6 canonicalization.
- **O(1) 88-Byte L1-Resident Country Bitset & Masks**: Evaluates ISO-3166-1 alpha-2 allowlists/denylists via an 11-word `[u64; 11]` bitset (`AA..ZZ`), an 8-bit continent bitmask, an `XxHash3_64` ASN set, and a risk-flag deny mask (`proxy`, `tor`, `datacenter`, `bot`).
- **Anti-Spoofing Client IP Extraction**: Resolves client IPs from peer socket addresses and configurable trusted-proxy headers (`CF-Connecting-IP`, `X-Forwarded-For`, `Forwarded`, `X-Real-IP`) using right-to-left trusted-hop peeling and SIMD/SWAR ASCII validation.
- **Zero-Future Fast Path & Frozen Wire Rejection**: Runs allowed, enriched, exempted, and monitored requests synchronously inside `try_handle_sync`; emits prebuilt frozen HTTP/1.1 `451 Unavailable For Legal Reasons` (or `403 Forbidden`) wire bytes in `Enforce` mode with clean HTTP/2, HTTP/3, and `HEAD` fallback.
- **Downstream Enrichment & 32-Stripe Telemetry**: Stores [`GeoLookup`] in `Context` (`ATTR_GEO_INFO`), optionally injects `X-Geo-Country`, `X-Geo-Continent`, `X-Geo-ASN`, and `X-Geo-Flags` headers, supports exact/prefix route and method scoping, and records cache-line-aligned 32-stripe atomic metrics.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_geoip::{
    GeoCidr, GeoCidrEntry, GeoIpConfig, GeoIpPlugin, GeoRecord, GEO_FLAG_TOR,
};

fn init_geoip() {
    let entry: GeoCidrEntry = GeoCidrEntry::new(
        GeoCidr::parse("203.0.113.0/24").unwrap(),
        GeoRecord::new(*b"US", *b"NA", 64512, 0),
    );
    GeoIpPlugin::init(
        GeoIpConfig::default()
            .with_entry(entry)
            .with_allow_country("US")
            .unwrap()
            .with_deny_flags(GEO_FLAG_TOR)
            .with_enrich_request_headers(true),
    )
    .expect("valid geoip configuration");
}
```

## Hook Priority

- `GeoIpHook`: `#[request_middleware(-124)]` (runs immediately after `IpFilterHook` at `-125` and before application middleware).

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
