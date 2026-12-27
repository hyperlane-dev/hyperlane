# hyperlane-plugin-geo-fence

Zero-overhead enterprise geographic perimeter, sanctions/embargo, and data-residency enforcement middleware for [Hyperlane](../../README.md).

## Features

- **Edge/CDN Geographic Identity**: Configurable ordered header chains (`CF-IPCountry`, `CloudFront-Viewer-Country`, `X-Country-Code`, `X-Geo-Region`, `X-Geo-Continent`, `X-Geo-ASN`) with single-pass compact-map extraction and SIMD/SWAR ASCII sanitization.
- **Anti-Spoofing Trusted-Proxy CIDR Gate**: Optional DIR-16 IPv4 fast root table and sorted disjoint IPv6 prefix table with IPv4-mapped IPv6 canonicalization. When configured, edge geo headers are trusted only from matching proxy peers and fall back to `Unknown` otherwise.
- **O(1) Geographic Matchers**:
  - 88-byte L1-resident `[u64; 11]` 676-bit perfect-hash ISO-3166-1 alpha-2 country bitmap (`(c0 - b'A') * 26 + (c1 - b'A')`).
  - 7-bit continent bitmask (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`).
  - Sorted deduplicated `u32` ASN allow/deny/challenge sets with 4-wide NEON/SSE2 SIMD scan and binary search.
- **Flexible Perimeters & Route Overrides**: `AllowList` (GDPR data residency, domestic-only APIs) and `DenyList` (OFAC sanctions embargo), plus segment-bounded per-route overrides (`GeoFenceRouteRule`) accelerated by 256-bit second-byte prefilter masks.
- **Tiered Enforcement**: `Allow`, `TagOnly`, `Redirect` (`302`/`307` with `Location`), `Challenge` (`403`/`451` with custom challenge header), and `Block` (`451`/`403`) with pre-frozen HTTP/1.1 full + `HEAD` wire frames and HTTP/2/HTTP/3 fallbacks.
- **Enterprise Presets & Telemetry**: 5 curated presets (`gdpr_eu_residency`, `us_sanctions_embargo`, `strict_domestic_api`, `cdn_edge_tagging`, `monitor_audit`), `monitor_only` dry-run mode, `emit_response_headers` debug echo, keep-alive `Context` slot reuse (`GeoFenceSummary`), zero-future synchronous hooks (`-166` / `-71`), and 32-stripe 128-byte-aligned atomic telemetry (`GeoFenceStats`).

## Hook Priorities

- `GeoFenceRequestHook`: `#[request_middleware(-166)]`
- `GeoFenceResponseHook`: `#[response_middleware(-71)]`

Both hooks remain transparent (`Status::Continue`) until `GeoFencePlugin::init(...)` is called.

## License

MIT License. See [LICENSE](../../LICENSE).
