# hyperlane-plugin-ip-reputation

Enterprise, zero-allocation hot-path IPv4/IPv6 CIDR threat-intelligence, threat-score, Tor/VPN/proxy/datacenter classification, and IP reputation enforcement middleware for Hyperlane.

## Features

- **O(1) DIR-16 IPv4 Prefix Table & Sorted Disjoint IPv6 Lookup**: Compiles IPv4 CIDRs into a 65,536-entry `/16` direct table (`tbl16`) with compact `/17..=/32` sub-buckets, and compiles IPv6 CIDRs into disjoint merged sorted intervals with `/8` radix CSR indexing. Assigns exact `(threat_score: 0..=100, category_flags: Tor | Proxy | Vpn | Datacenter | Botnet | Scanner | Abuse | TrustedAllow)` per IP, with `O(1)` allowlist bypass always overriding threat lists and automatic IPv4-mapped IPv6 (`::ffff:a.b.c.d`) canonicalization.
- **Trusted-Proxy Real IP Extraction**: Right-to-left proxy chain peeling across `X-Forwarded-For`, RFC 7239 `Forwarded` (`for=...`), `X-Real-IP`, and `RemoteAddr` using 16-byte NEON/SSE2 (+ 8-byte SWAR) delimiter scanning and unrolled zero-allocation IPv4/IPv6 parsing.
- **Tiered Enforcement & Frozen Wire Responses**: Evaluates configurable score thresholds and category masks into `Allow`, `TagOnly` (injecting stack-formatted `X-IP-Reputation-Score` and `X-IP-Reputation-Categories`), `Challenge` (pre-frozen HTTP/1.1 `429 Too Many Requests` or `403 Forbidden` with `Retry-After`, full + `HEAD` wire frames, and HTTP/2/HTTP/3 fallback), or `Block` (pre-frozen HTTP/1.1 `403 Forbidden` full + `HEAD` wire frames and HTTP/2/HTTP/3 fallback).
- **Path Exclusions, Diagnostics & Monitor Mode**: Segment-bounded `excluded_paths` and `excluded_prefixes` accelerated by 256-bit 2-byte mixed prefilter masks, optional `X-IP-Reputation-Action` response header echo, `monitor_only` dry-run mode, keep-alive `IpReputationSummary` slot reuse, 5 enterprise presets (`strict_api_perimeter`, `block_tor_and_botnets`, `tag_anonymous_proxies`, `high_security_checkout`, `monitor_audit`), and 32-stripe `#[repr(align(128))]` atomic telemetry.

## Middleware Priorities

- `IpReputationRequestHook`: `#[request_middleware(-164)]`
- `IpReputationResponseHook`: `#[response_middleware(-2)]`

## Quick Start

```rust
use hyperlane_plugin_ip_reputation::{
    CATEGORY_BOTNET, CATEGORY_TOR, IpReputationConfig, IpReputationEntry, IpReputationPlugin,
};

let config = IpReputationConfig::strict_api_perimeter()
    .with_threat_entry(IpReputationEntry::new("198.51.100.0/24", 95, CATEGORY_TOR))
    .with_threat_entry(IpReputationEntry::new("203.0.113.10/32", 90, CATEGORY_BOTNET))
    .with_allowlist(["198.51.100.42/32"])
    .with_excluded_paths(["/healthz"])
    .with_emit_action_header(true);

let _plugin = IpReputationPlugin::init(config).expect("valid ip reputation config");
```
