# hyperlane-plugin-request-id

Enterprise distributed request ID and correlation ID middleware for Hyperlane.

## Features

- **Configurable Generation Strategies (`RequestIdStrategy`)**:
  - `UuidV7` (default): RFC 9562 time-ordered 36-byte hex UUIDv7 with thread-local monotonic 12-bit sub-millisecond counter and OS-seeded `xoroshiro128++` PRNG formatted on the stack via `MaybeUninit`.
  - `Ulid`: 26-byte Crockford Base32 monotonic ULID formatted directly on the stack via `MaybeUninit`.
  - `PrefixedBase62 { prefix, random_len }` & `PrefixedHex { prefix, random_len }`: Stripe-style prefixed IDs (for example `req_...`).
  - `Custom(RequestIdGenerator)`: user-supplied `Arc<dyn Fn() -> String + Send + Sync>` generator.
- **16-Byte NEON / SSE2 (+ 8-Byte SWAR) Sanitization**:
  - Validates incoming request IDs strictly against printable safe ASCII `[A-Za-z0-9._-]` and configurable `min_length..=max_length` bounds (`1..=128` by default), blocking CRLF/header-injection and oversized payloads.
- **Incoming Header Trust Policies (`RequestIdTrustPolicy`)**:
  - `AlwaysGenerate`: always generates a fresh request ID.
  - `TrustValidOrGenerate` (default): trusts valid incoming IDs from primary or ordered fallback alias headers (`X-Request-Id`, `X-Correlation-Id`, `Request-Id`) and replaces invalid or absent IDs.
  - `TrustValidOrReject400`: rejects malformed incoming IDs with a frozen pre-serialized HTTP/1.1 `400 Bad Request` wire buffer (with HTTP/2 & HTTP/3 fallback) in `Enforce` mode, or logs/monitors in `Monitor` mode.
- **Context Propagation & Response Echo**:
  - Propagates the active ID into `Context` attributes (default `"request_id"`), optionally normalizes the incoming request header, and echoes the configurable response header (`X-Request-Id` by default).
- **Zero-Future Synchronous Fast Paths**:
  - Both `RequestIdRequestHook` (`#[request_middleware(-114)]`) and `RequestIdResponseHook` (`#[response_middleware(-50)]`) execute synchronously through `ServerHook::try_handle_sync` on normal traffic with zero async state-machine overhead.
- **32-Stripe Cache-Line-Aligned Telemetry**:
  - Tracks `generated`, `propagated`, `invalid_replaced`, `invalid_rejected`, `echoed`, and `skipped` counters across 32 `#[repr(align(128))]` atomic stripes.

## Middleware Priorities

- `RequestIdRequestHook` — `#[request_middleware(-114)]`
- `RequestIdResponseHook` — `#[response_middleware(-50)]`

## Quick Start

```rust
use hyperlane::Server;
use hyperlane_plugin_request_id::{
    RequestIdConfig, RequestIdPlugin, RequestIdStrategy, RequestIdTrustPolicy,
};

let config = RequestIdConfig::default()
    .with_strategy(RequestIdStrategy::UuidV7)
    .with_trust_policy(RequestIdTrustPolicy::TrustValidOrGenerate)
    .with_fallback_headers(["x-correlation-id", "request-id"]);
RequestIdPlugin::init(config).expect("valid request-id config");

let mut server = Server::default();
server.run().await?;
```
