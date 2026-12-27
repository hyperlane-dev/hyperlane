# hyperlane-plugin-link-canonical

Enterprise RFC 6596 canonical `Link` response header middleware plugin for Hyperlane (`Link: <https://canonical.example.com/path>; rel="canonical"`).

## Features

- **Request-Phase Canonical URL Resolution (`#[request_middleware(-148)]`)**:
  - Resolves canonical URLs from pre-validated `base_origin`, `canonical_host` overrides, `force_https`, `lowercase_path`, `trailing_slash_mode` (`Preserve`, `Strip`, `Append`), and `query_param_mode` (`StripAll`, `KeepAllowlist`, `StripDenylist` with built-in marketing/tracking defaults, or `PreserveAll`).
  - Supports exact `excluded_paths`, segment-bounded `excluded_prefixes`, and segment-bounded `LinkCanonicalPathRule` overrides (`Exact` and longest-prefix `Prefix`) with 256-bit first-byte prefilter masks, including explicit pinned canonical URLs per route prefix.
  - Protects header framing with 16-byte NEON / 16-byte SSE2 / 8-byte SWAR unsafe-byte scanning that blocks CR/LF/NUL injection and percent-encodes unsafe `<`, `>`, `"`, `\`, space, and non-ASCII bytes before header assembly.
  - Reuses keep-alive `Context` attribute slots (`LinkCanonicalSummary`) with pre-built RFC 6596 `Link` values assembled in a 256-byte stack buffer.
- **Response-Phase Stamping & Smart Merging (`#[response_middleware(-18)]`)**:
  - Enforces configurable status-code ranges (default `200..=299`) and `LinkCanonicalContentTypeFilter` (`All`, `HtmlAndDocs`, `NonHtmlOnly`).
  - Merges cleanly with existing `Link` headers (appending `, <...>; rel="canonical"` when no `rel="canonical"` entry is present, skipping existing canonical links unless `overwrite_existing = true`).
  - Optional diagnostic `X-Canonical-Source` header, zero-future `ServerHook::try_handle_sync` fast paths, curated presets (`StrictSeoHttps`, `StripTrackingParams`, `NonHtmlAssetsOnly`, `AuditOnly`, `Disabled`), and 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Usage

```rust
use hyperlane::Server;
use hyperlane_plugin_link_canonical::{
    LinkCanonicalConfig, LinkCanonicalPlugin, LinkCanonicalPreset,
};

let mut config: LinkCanonicalConfig =
    LinkCanonicalConfig::from_preset(LinkCanonicalPreset::StripTrackingParams);
config
    .get_mut_default_policy()
    .set_base_origin(Some("https://example.com".to_owned()));
let _engine = LinkCanonicalPlugin::init(config)?;

let mut server: Server = Server::default();
let _control = server.run().await?;
```
