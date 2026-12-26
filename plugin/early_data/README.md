# hyperlane-plugin-early-data

Zero-allocation hot-path RFC 8470 TLS 0-RTT Early Data replay-protection middleware for Hyperlane.

## Features

- **RFC 8470 §5.1 Header Inspection**: Fast 16-byte NEON/SSE2 SIMD parsing and validation of `Early-Data: 1` with malformed-header detection across `AllowSafe`, `Strict`, and `Monitor` operating modes.
- **Bitmask Safe-Method Allowlist**: `O(1)` bitmask check defaulting to RFC 9110 safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`), fully customizable via `EarlyDataConfig::with_safe_methods`.
- **Path-Rule Overrides**: Exact-match (`O(1)` linear / `XxHash3_64` map) and segment-bounded longest-prefix-first `EarlyDataPathRule` overrides (`Allow`, `Reject`, `Bypass`) for endpoints such as `/auth/` or `/payment/`.
- **Query-String Replay Guard**: Optional `reject_safe_with_query` mode blocking 0-RTT requests carrying query parameters on non-idempotent search or callback URLs.
- **Pre-Baked Frozen HTTP/1.1 `425 Too Early` Wire Buffers**: Zero-allocation `GET`/`HEAD` JSON or plain-text `425 Too Early` responses with `Retry-After`, `Cache-Control: no-store`, and `Vary: Early-Data`, plus full HTTP/2 and HTTP/3 fallback.
- **Deduplicated `Vary: Early-Data` Merging**: 16-byte NEON/SSE2 SIMD `Vary` header scanning preventing duplicate `Early-Data` or `*` entries, plus optional `Early-Data-Status` diagnostic headers.
- **Zero-Future Synchronous Hooks**: Both `EarlyDataRequestHook` (`priority = -117`) and `EarlyDataResponseHook` (`priority = -47`) execute via `ServerHook::try_handle_sync` with near-zero overhead when `Early-Data` is absent.
- **32-Stripe Cache-Line-Aligned Telemetry**: Lock-free `#[repr(align(128))]` atomic counters tracking `total_requests`, `early_data_requests`, `allowed_early_data`, `rejected_425`, `monitored_unsafe`, `malformed_header`, and `vary_injected`.

## License

MIT
