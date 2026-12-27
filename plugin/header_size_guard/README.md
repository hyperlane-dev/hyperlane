# hyperlane-plugin-header-size-guard

Zero-allocation hot-path enterprise RFC 9110 / OWASP HTTP Request Header and URI DoS Guard middleware for Hyperlane.

## Features

- **Comprehensive Header & URI Budgets**: Enforces configurable caps on `max_header_count`, `max_header_name_bytes`, `max_header_value_bytes`, `max_total_header_bytes`, `max_cookie_bytes`, `max_uri_bytes`, and `max_query_bytes` in a single allocation-free pass.
- **SIMD Control-Character Smuggling Defense**: Scans header names, header values, paths, and queries using 16-byte NEON/SSE2 (with 8-byte SWAR fallback) to block NUL, bare CR/LF, and C0/DEL header smuggling bytes with `400 Bad Request`.
- **Segment-Bounded Path Rules & Exemptions**: Supports longest-prefix segment-bounded budget overrides, exact and prefix path exclusions, case-insensitive `exempt_headers` for oversized value exemptions, and `monitor_only` audit mode.
- **Frozen Wire Frames with Protocol Fallback**: Prebuilds frozen HTTP/1.1 full and `HEAD` wire responses for `431 Request Header Fields Too Large`, `414 URI Too Long`, and `400 Bad Request` with automatic HTTP/2 and HTTP/3 structured fallback.
- **Keep-Alive Context Reuse & Diagnostic Headers**: Stores `HeaderBudgetSummary` in a reusable `Context` attribute slot and optionally emits `X-Header-Budget-Used` (stack `MaybeUninit` integer formatting) and `X-Header-Guard-Action` response headers with zero-allocation skip when disabled.
- **Zero-Future Sync Hooks & Lock-Free Telemetry**: Registers at `#[request_middleware(-140)]` and `#[response_middleware(-26)]` with `try_handle_sync` fast paths and 32-stripe 128-byte-aligned atomic counters.

## Quick Start

```rust
use hyperlane_plugin_header_size_guard::{
    HeaderSizeGuardConfig, HeaderSizeGuardPlugin, HeaderSizeGuardPreset,
};

let config = HeaderSizeGuardConfig::from_preset(HeaderSizeGuardPreset::StandardApi);
let _engine = HeaderSizeGuardPlugin::init(config).expect("valid header-size-guard config");
```
