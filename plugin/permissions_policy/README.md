# hyperlane-plugin-permissions-policy

Enterprise W3C `Permissions-Policy`, Cross-Origin Isolation (`COOP` / `COEP` / `CORP`), `Origin-Agent-Cluster`, `Document-Policy`, and Fetch Metadata (`Sec-Fetch-Site` / `Sec-Fetch-Mode` / `Sec-Fetch-Dest`) browser-sandbox middleware for [`hyperlane`](../../README.md).

## Features

- **Typed W3C `Permissions-Policy` Directive Builder**: Strongly typed `PermissionsFeature` directives (`camera`, `microphone`, `geolocation`, `payment`, `usb`, `fullscreen`, `autoplay`, `clipboard-read`, `clipboard-write`, `display-capture`, `accelerometer`, `gyroscope`, `magnetometer`, `browsing-topics`, `interest-cohort`, and validated `Custom`) with structured `PermissionsAllowlist` values (`None` `()`, `SelfOnly` `(self)`, `Any` `*`, `Origins`, `SelfAndOrigins`), pre-compiled once into a single frozen `Arc<str>` header.
- **Enterprise Presets**:
  - `PermissionsPolicyPreset::Strict`: Locks down all sensitive browser APIs to `()`, with `COOP: same-origin`, `CORP: same-origin`, and `Origin-Agent-Cluster: ?1`.
  - `PermissionsPolicyPreset::Standard`: Balanced baseline allowing `(self)` for fullscreen, autoplay, and clipboard-write while restricting sensors/hardware/payment to `()`.
  - `PermissionsPolicyPreset::CrossOriginIsolated`: Full Cross-Origin Isolation (`COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, `Origin-Agent-Cluster: ?1`) enabling `SharedArrayBuffer` and WebAssembly threads.
- **Optional Fetch Metadata Request Guard (`#[request_middleware(-69)]`)**: Enforces or monitors W3C Fetch Metadata (`Sec-Fetch-Site` / `Sec-Fetch-Mode` / `Sec-Fetch-Dest`) with configurable trusted cross-site `Origin` allowlists, path/prefix/method exclusions, `Enforce`/`Monitor` modes, and frozen HTTP/1.1 `403 Forbidden` GET/HEAD wire buffers plus HTTP/2 and HTTP/3 fallback.
- **Longest-Prefix Path Overrides & `skip_if_already_set`**: Segment-bounded overrides (for example `/embed` allowing `fullscreen=(self)` or `/api` skipping sandbox headers) and non-destructive header preservation.
- **Zero-Future Synchronous Hooks & 32-Stripe Telemetry**: Both `PermissionsPolicyRequestHook` (`-69`) and `PermissionsPolicyResponseHook` (`-49`) implement `ServerHook::try_handle_sync` with 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Hook Order

- `PermissionsPolicyRequestHook`: `#[request_middleware(-69)]`
- `PermissionsPolicyResponseHook`: `#[response_middleware(-49)]`

## Quick Start

```rust,no_run
use hyperlane_plugin_permissions_policy::{
    FetchMetadataConfig, PermissionsAllowlist, PermissionsFeature, PermissionsPolicyBundle,
    PermissionsPolicyConfig, PermissionsPolicyPlugin, PermissionsPolicyPreset,
};

let config = PermissionsPolicyConfig::from_preset(PermissionsPolicyPreset::CrossOriginIsolated)
    .with_path_override(
        "/embed",
        PermissionsPolicyBundle::from_preset(PermissionsPolicyPreset::Standard)
            .with_directive(PermissionsFeature::Fullscreen, PermissionsAllowlist::Any),
    )
    .with_path_override("/api", PermissionsPolicyBundle::skip())
    .with_fetch_metadata(
        FetchMetadataConfig::default()
            .with_enabled(true)
            .with_trusted_origins(["https://partner.example.com"]),
    );

PermissionsPolicyPlugin::init(config).expect("valid permissions-policy config");
```

## License

MIT — see [LICENSE](../../LICENSE).
