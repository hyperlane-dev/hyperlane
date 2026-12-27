# hyperlane-plugin-method-override

Zero-allocation hot-path enterprise HTTP Method Override middleware for Hyperlane, enabling HTML forms, legacy clients, and restrictive corporate proxies to tunnel `PUT`, `PATCH`, and `DELETE` semantics safely over `POST`.

## Features

- **Strict Source-Method Gate**: Defaults to `POST` only (bitmask configurable) to prevent cache poisoning and CSRF via `GET`/`HEAD` method overrides.
- **Prioritized Override Extraction**: Inspects configurable headers in priority order (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) and optional query parameter (`_method`, disabled by default).
- **SIMD Token Validation & Smuggling Defense**: Validates target method tokens with 16-byte NEON/SSE2 and 8-byte SWAR RFC 7230 scanners, matching canonical allowed target methods (default `PUT | PATCH | DELETE`) while strictly forbidding `TRACE` and `CONNECT` at both compile time and runtime.
- **Segment-Bounded Path Rules**: Supports longest-prefix segment-bounded overrides plus exact and prefix exclusions.
- **Configurable Disallowed Handling**: Choose between `Ignore`, `405 Method Not Allowed`, or `400 Bad Request` using frozen HTTP/1.1 wire frames with automatic HTTP/2, HTTP/3, and `HEAD` fallback.
- **Keep-Alive Context Reuse & Response Headers**: Mutates request method in place, stashes `MethodOverrideState` in a reusable `Context` slot, merges `Vary: X-HTTP-Method-Override` without duplication via a stack `MaybeUninit` buffer, and optionally emits `X-Original-Method`.
- **Zero-Future Sync Hooks & Lock-Free Telemetry**: Registers at `#[request_middleware(-137)]` and `#[response_middleware(-29)]` with `try_handle_sync` fast paths and 32-stripe 128-byte-aligned atomic counters.

## Quick Start

```rust
use hyperlane_plugin_method_override::{
    MethodOverrideConfig, MethodOverridePlugin, MethodOverridePreset,
};

let config = MethodOverrideConfig::from_preset(MethodOverridePreset::RestStandard);
let _engine = MethodOverridePlugin::init(config).expect("valid method-override config");
```
