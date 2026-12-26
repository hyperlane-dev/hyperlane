# hyperlane-plugin-header-transform

Zero-allocation hot-path enterprise **Request and Response Header Transformation, Normalization, and Redaction** middleware for [Hyperlane](https://github.com/hyperlane-dev/hyperlane).

## Features

- **Dual-Phase Pre-Compiled Rule Engine**: Separates request-phase (`RequestHeaderTransformHook`, priority `-101`) and response-phase (`ResponseHeaderTransformHook`, priority `-52`) rules at compile time with zero runtime config parsing.
- **Full Header Action Set**:
  - `Set` — insert or replace a header with a canonical value.
  - `Add` — append a value to an existing header or create it when absent.
  - `SetIfMissing` — insert a default header only when absent.
  - `Remove` — remove a header case-insensitively.
  - `RemovePrefix` — strip every header matching a case-insensitive prefix (e.g., `X-Internal-*`) without allocating.
  - `Rename` — move all values from one header name to another case-insensitively.
  - `Redact` — mask sensitive header values (preserving the last `N` characters with a configurable mask character, or replacing completely with a static token such as `[REDACTED]`).
- **O(1) Bitmask & Route Scoping**: Filter rules by segment-bounded path prefixes, exact paths (auto-upgraded to `XxHash3_64` hash sets above 8 entries), excluded prefixes, HTTP method bitmasks (`METHOD_MASK_*`), response status classes (`STATUS_CLASS_1XX`..`STATUS_CLASS_5XX`), and exact HTTP status codes (`100..=599`).
- **SIMD RFC 9110 Validation at Build Time**: 16-byte NEON (`aarch64`) / SSE2 (`x86_64`) and 8-byte SWAR header name and value validation rejecting CRLF injection and forbidden control bytes during `HeaderTransformEngine::compile`.
- **Zero-Future Hot Path & Telemetry**: Both request and response hooks execute via `ServerHook::try_handle_sync` with zero future allocation, supporting `Active` and `Monitor` modes and 32-stripe `#[repr(align(128))]` atomic telemetry (`req_transformed`, `resp_transformed`, `headers_set`, `headers_removed`, `headers_redacted`, `skipped`).

## Usage

```rust
use hyperlane_plugin_header_transform::{
    HeaderAction, HeaderRuleScope, HeaderTransformConfig, HeaderTransformPlugin,
    HeaderTransformRule, METHOD_MASK_GET, STATUS_CLASS_5XX,
};

let config = HeaderTransformConfig::default()
    .request_remove_prefix("X-Internal-")
    .request_set_if_missing("X-Forwarded-Proto", "https")
    .request_redact("Authorization", 4)
    .response_set("X-Powered-By", "Hyperlane")
    .response_remove("Server")
    .with_rule(
        HeaderTransformRule::response(HeaderAction::Set {
            name: "Cache-Control".to_owned(),
            value: "no-store".to_owned(),
        })
        .with_scope(
            HeaderRuleScope::default()
                .with_path_prefix("/api")
                .with_methods_mask(METHOD_MASK_GET)
                .with_status_class_mask(STATUS_CLASS_5XX),
        ),
    )
    .with_exempt_path("/healthz");

HeaderTransformPlugin::init(config).expect("valid header transform config");
```

## Hook Priorities

- `RequestHeaderTransformHook`: `#[request_middleware(-101)]` (runs immediately after `RewriteHook` at `-102` and before `CorsRequestHook` at `-100`).
- `ResponseHeaderTransformHook`: `#[response_middleware(-52)]` (runs immediately after `ChaosResponseHook` at `-53` and before observability hooks).

## License

MIT
