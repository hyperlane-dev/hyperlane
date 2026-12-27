# hyperlane-plugin-vary-normalize

Zero-allocation hot-path CDN and reverse-proxy cache-hit-ratio optimizer (`Vary` and cache-key header normalization) middleware plugin for Hyperlane.

## Features

- **Inbound Cache-Key Normalization (`#[request_middleware(-139)]`)**:
  - **`Accept-Encoding`**: Collapses arbitrary encoding permutations and q-values into canonical priority order (`br`, `zstd`, `gzip`, `deflate`, `identity`) respecting `q=0` exclusions and `*` wildcards, supporting both `CanonicalList` and `BestSingle` modes with frozen static strings on common combinations.
  - **`Accept-Language`**: Collapses weighted regional tags (e.g. `en-US,en;q=0.9,ja;q=0.8`) into canonical lowercase primary tags or allowlisted tags with configurable fallback.
  - **`Save-Data`**: Normalizes `"on"` (case-insensitive) to canonical `"on"` and strips non-`"on"` noise values (or strips unconditionally in `StripAll` mode).
  - **Device-Class Bucketing**: Classifies inbound `User-Agent` headers into bounded `bot`, `mobile`, `tablet`, or `desktop` buckets stored in `VaryNormalizeContext` and an optional canonical request header (default `x-device-class`).
- **Outbound `Vary` Normalization (`#[response_middleware(-27)]`)**:
  - Deduplicates, normalizes case (`CanonicalTitle` or `Lowercase`), and sorts outbound `Vary` tokens on a stack buffer with zero heap allocation on common responses.
  - Enforces RFC 9110 §12.5.5 `Vary: *` dominance, strips configured high-cardinality tokens (`User-Agent`, `Cookie`, `Authorization`), appends required canonical tokens without duplication, removes empty `Vary` headers, and emits frozen static strings on common single/dual/triple-token combinations.
- **SIMD Scanner, Path Rules, Presets & 32-Stripe Telemetry**:
  - 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), and 8-byte SWAR delimiter and uppercase scanning.
  - Segment-bounded `Exact` and longest-prefix `Prefix` path overrides (`Normalize`, `Bypass`, `RequestOnly`, `ResponseOnly`), curated presets (`CdnOptimal`, `EncodingOnly`, `StrictCacheKey`, `Disabled`), zero-future `ServerHook::try_handle_sync` fast paths, and 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Usage

```rust
use hyperlane::Server;
use hyperlane_plugin_vary_normalize::{
    VaryNormalizeConfig, VaryNormalizePlugin, VaryNormalizePreset,
};

let config: VaryNormalizeConfig = VaryNormalizeConfig::from_preset(VaryNormalizePreset::CdnOptimal);
let _engine = VaryNormalizePlugin::init(config)?;

let mut server: Server = Server::default();
let _control = server.run().await?;
```
