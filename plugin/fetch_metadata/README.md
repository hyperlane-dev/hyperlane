# hyperlane-plugin-fetch-metadata

Zero-allocation hot-path W3C Fetch Metadata Resource Isolation Policy middleware plugin for Hyperlane.

## Features

- **Typed W3C Fetch Metadata Parsing**: Zero-allocation parsing of `Sec-Fetch-Site` (`same-origin`, `same-site`, `cross-site`, `none`), `Sec-Fetch-Mode` (`navigate`, `cors`, `no-cors`, `same-origin`, `websocket`), `Sec-Fetch-Dest` (all standard W3C destination tokens), and `Sec-Fetch-User` (`?1`).
- **Compile-Time SIMD Matching**: 16-byte `aarch64` NEON, 16-byte `x86_64` SSE2, and 8-byte portable SWAR ASCII case-insensitive matching and `Vary` comma scanning without runtime CPU detection overhead.
- **Presets & Enforcement Modes**: Built-in `Strict`, `StandardNavigation` (W3C Resource Isolation Policy baseline), and `ApiOnly` presets, with `Enforce` and `ReportOnly` modes.
- **Path Exemptions & Custom Cross-Site Rules**: Exact and segment-bounded prefix exemptions (with HTTP method bitmasks) for webhooks, public assets, and OAuth callbacks, plus fine-grained `(methods, mode, dest, require_user)` cross-site allow rules and automatic CORS preflight exemptions.
- **Frozen HTTP/1.1 Rejections & H2/H3 Fallback**: Prebuilt immutable HTTP/1.1 `403 Forbidden` wire buffers on the rejection path with automatic HTTP/2, HTTP/3, and `HEAD`-safe response fallback.
- **Zero-Allocation `Vary` Injection & Merging**: Automatically emits `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site` via a frozen header fast path or 256-byte stack deduplicated merge.
- **Zero-Future Synchronous Fast Paths & Telemetry**: Both hooks (`#[request_middleware(-122)]` and `#[response_middleware(-39)]`) execute synchronously on the hot path and record lock-free 32-stripe cache-line-aligned atomic telemetry.

## Middleware Priorities

- `FetchMetadataRequestHook`: `#[request_middleware(-122)]`
- `FetchMetadataResponseHook`: `#[response_middleware(-39)]`

## Quick Start

```rust
use hyperlane_plugin_fetch_metadata::*;

let config: FetchMetadataConfig =
    FetchMetadataConfig::from_preset(FetchMetadataPreset::StandardNavigation)
        .with_exempt_path(FetchMetadataPathRule::prefix("/webhooks").with_methods(METHOD_BIT_POST))
        .with_exempt_path(FetchMetadataPathRule::exact("/oauth/callback").with_methods(METHOD_BIT_GET));
let _engine: FetchMetadataEngine = FetchMetadataPlugin::init(config)?;
```
