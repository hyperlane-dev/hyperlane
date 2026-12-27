# hyperlane-plugin-ws-ratelimit

Lock-free 64-shard WebSocket handshake, concurrent-connection, message-rate, and byte-bandwidth rate-limiting middleware plugin for [Hyperlane](../../README.md).

## Features

- **Lock-Free 64-Shard Limiter**: 128-byte cache-line-aligned atomic shards with `XxHash3_64` composite keys across client IP (DIR-16 IPv4/IPv6 trusted-proxy `X-Forwarded-For` / `Forwarded` / `X-Real-IP` peeling), tenant header, `Sec-WebSocket-Protocol` subprotocol, IP+subprotocol, or global buckets.
- **SIMD/SWAR Upgrade & Compression Bomb Guard**: 16-byte NEON/SSE2 and 64-bit SWAR case-insensitive header validation for `Upgrade: websocket`, `Connection: Upgrade`, RFC 6455 `Sec-WebSocket-Key`, `Sec-WebSocket-Version: 13`, and `Sec-WebSocket-Extensions` (`permessage-deflate` compression-bomb protection).
- **Per-Key Connection Caps with RAII Handles**: Wait-free CAS concurrent-connection caps with global ceiling and panic/drop-safe `WsConnectionGuard` handles.
- **GCRA Handshake, Message & Byte-Bandwidth Quotas**: Pure-integer nanosecond GCRA token buckets for handshake bursts, per-message frame rates, per-frame payload caps, and byte-bandwidth quotas.
- **Origin Allowlist & Segment-Bounded Path Rules**: Exact/wildcard origin enforcement (`403 Forbidden`), path exclusions, and per-prefix rate overrides backed by 256-bit prefilter masks.
- **Zero-Future Synchronous Hooks & Frozen Wire Frames**: Automatically registers at `#[request_middleware(-172)]` and `#[response_middleware(-79)]` with frozen HTTP/1.1 `429`/`403`/`503`/`400` full and `HEAD` wire frames, HTTP/2 and HTTP/3 fallback, `Retry-After` / `X-WS-RateLimit-*` headers, `monitor_only` audit mode, five enterprise presets, keep-alive summary slot reuse, and 32-stripe atomic telemetry.

## License

MIT
