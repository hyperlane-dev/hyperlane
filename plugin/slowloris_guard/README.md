# hyperlane-plugin-slowloris-guard

Zero-allocation hot-path enterprise Slowloris, Slow-POST, and connection-exhaustion defense middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Highlights

- **64-Shard Lock-Free Per-IP Tracker**: Tracks active concurrent requests, monotonic violation strikes, and temporary cooldown bans across 64 cache-line-aligned (`#[repr(align(128))]`) shards with O(1) expired-slot eviction and zero global mutexes.
- **Slowloris & Slow-POST Defense**: Enforces per-IP concurrent connection ceilings (`max_concurrent_per_ip`), header count and cumulative header byte budgets (`max_header_count`, `max_total_header_bytes`), incomplete Slow-POST detection (`max_content_length_without_body`), and minimum body upload throughput (`min_body_throughput_bps`).
- **Socket-Reclaiming Frozen `408` / `429` Wire Frames**: Pre-serializes canonical HTTP/1.1 full and `HEAD` `408 Request Timeout` and `429 Too Many Requests` wire responses stamped with `Connection: close` to immediately reclaim server sockets, with transparent HTTP/2 and HTTP/3 fallback.
- **Anti-Spoofing Trusted Proxy IP Resolution**: Extracts real client IPs via SIMD/SWAR reverse-`X-Forwarded-For` peeling, RFC 7239 `Forwarded`, and `X-Real-IP` strictly when the peer socket belongs to a configured trusted proxy CIDR, falling back safely to the direct peer IP.
- **Zero-Future Sync Hooks & 32-Stripe Telemetry**: Registers `SlowlorisGuardRequestHook` (`#[request_middleware(-156)]`) and `SlowlorisGuardResponseHook` (`#[response_middleware(-10)]`) with 256-bit first-byte path exclusion prefilters, 5 enterprise presets, keep-alive `Context` slot reuse, optional `X-Slowloris-Action` diagnostics, and 32-stripe 128-byte-aligned atomic telemetry.

## Quick Start

```rust,ignore
use hyperlane_plugin_slowloris_guard::{SlowlorisGuardPlugin, SlowlorisGuardPreset};

SlowlorisGuardPlugin::init_preset(SlowlorisGuardPreset::BalancedApi)?;
```

## License

MIT
