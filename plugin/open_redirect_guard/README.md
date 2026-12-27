# hyperlane-plugin-open-redirect-guard

Zero-allocation hot-path enterprise OWASP Open Redirect Prevention middleware for Hyperlane.

## Features

- **Request-Phase Redirect Parameter & Header Validation**: Single-pass scan of configured redirect query parameters (`next`, `redirect`, `return_to`, `redirect_uri`, `continue`, `url`, `goto`, `target`, `dest`) and optional headers (`Referer` or custom redirect headers) with 16-byte NEON/SSE2 SIMD smuggling detection and iterative stack percent-decoding.
- **OWASP Bypass Defense**: Rejects raw and percent-encoded CRLF/NUL/control-character smuggling, protocol-relative bypasses (`//evil.com`, `/\evil.com`, `\/evil.com`, `\\evil.com`), dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`), userinfo spoofing (`good.com@evil.com`), optional insecure `http:` downgrade, and untrusted hosts outside exact or wildcard (`*.example.com`) allowlists or same-origin `Host`.
- **Response-Phase `3xx` `Location` Inspection**: Validates `301`/`302`/`303`/`307`/`308` response `Location` headers with configurable `Block`, `SanitizeFallback` (rewrites untrusted `Location` to a safe fallback path such as `"/"`), or `MonitorOnly` audit mode.
- **Segment-Bounded Path Rules & Exclusions**: Supports longest-prefix segment-bounded `OpenRedirectGuardPathRule` overrides, exact and prefix exclusions accelerated by 256-bit first-byte prefilter masks, and curated presets (`StandardWeb`, `StrictSameOrigin`, `MultiDomainSso`, `AuditOnly`, `Disabled`).
- **Frozen Wire Frames, Keep-Alive Context Reuse & Telemetry**: Prebuilds frozen HTTP/1.1 full and `HEAD` wire frames for `400`/`403` rejections with HTTP/2 and HTTP/3 fallback, reuses `OpenRedirectGuardSummary` slots on keep-alive connections, optionally emits `X-Open-Redirect-Guard` using stack `MaybeUninit` formatting, registers at `#[request_middleware(-143)]` and `#[response_middleware(-23)]`, and exposes 32-stripe 128-byte-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane_plugin_open_redirect_guard::{
    OpenRedirectGuardConfig, OpenRedirectGuardPlugin, OpenRedirectGuardPreset,
};

let config = OpenRedirectGuardConfig::from_preset(OpenRedirectGuardPreset::StandardWeb)
    .with_allowed_host("app.example.com")
    .with_allowed_host("*.trusted.example.com");
let _engine = OpenRedirectGuardPlugin::init(config).expect("valid open-redirect-guard config");
```
