# hyperlane-plugin-dns-prefetch-control

Enterprise OWASP / Helmet browser-hardening response header bundle middleware plugin for Hyperlane (`X-DNS-Prefetch-Control`, `X-Permitted-Cross-Domain-Policies`, `X-Download-Options`, `X-Content-Type-Options`, `Origin-Agent-Cluster`, and optional `X-Hardening-Profile`).

## Features

- **Request-Phase Path & Rule Resolution (`#[request_middleware(-146)]`)**:
  - Resolves `excluded_paths`, segment-bounded `excluded_prefixes`, and segment-bounded `DnsPrefetchControlPathRule` overrides (`Exact` and longest-prefix `Prefix`) using 256-bit first-byte prefix prefilter masks for `O(1)` non-match rejection.
  - Stashes and reuses per-request resolution state (`DnsPrefetchControlSummary`) inside keep-alive `Context` slots without reallocating attribute map keys.
- **Response-Phase Zero-Allocation Header Bundle Stamping (`#[response_middleware(-20)]`)**:
  - Stamps the full browser-hardening header bundle from pre-frozen static header value bytes:
    1. `X-DNS-Prefetch-Control`: `off` or `on`.
    2. `X-Permitted-Cross-Domain-Policies`: `none`, `master-only`, `by-content-type`, `by-ftp-filename`, `all`, or `by-content-only`.
    3. `X-Download-Options`: `noopen`.
    4. `X-Content-Type-Options`: optional `nosniff`.
    5. `Origin-Agent-Cluster`: optional `?1`.
    6. `X-Hardening-Profile`: optional diagnostic profile label.
  - Single-pass small-map (`len <= 16`) header presence scan and `Content-Type` extraction with branchless packed `u64` `text/html` / `application/xhtml+xml` matching for `html_only` mode and `overwrite_existing` control.
- **Presets, Dynamic Overrides & 32-Stripe Telemetry**:
  - Curated presets (`StrictPrivacy`, `PerformancePrefetch`, `EnterpriseFullBundle`, `MinimalOff`, `Disabled`).
  - Zero-future `ServerHook::try_handle_sync` fast paths on both hooks and 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Usage

```rust
use hyperlane::Server;
use hyperlane_plugin_dns_prefetch_control::{
    DnsPrefetchControlConfig, DnsPrefetchControlPlugin, DnsPrefetchControlPreset,
};

let config: DnsPrefetchControlConfig =
    DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle);
let _engine = DnsPrefetchControlPlugin::init(config)?;

let mut server: Server = Server::default();
let _control = server.run().await?;
```
