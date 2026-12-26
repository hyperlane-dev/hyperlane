# hyperlane-plugin-bot-guard

Zero-allocation hot-path enterprise bot and scraper mitigation engine for Hyperlane.

## Features

- **Pre-Compiled Case-Insensitive Aho-Corasick DFA**: Flat contiguous state table scanning `User-Agent` in a single `O(n)` pass with zero heap allocations, classifying requests into `VerifiedCrawler`, `MaliciousBot`, `HeadlessAutomation`, or `Standard`.
- **O(1) Bitmask Header-Anomaly & Browser-Fingerprint Scoring**: Evaluates missing `User-Agent`, oversized `User-Agent`, missing `Accept`, missing `Accept-Language`, modern browser `User-Agent` missing `Sec-Fetch-*` or `Sec-CH-UA`, and HTTP/1.0 modern-browser mismatches against a configurable risk threshold.
- **64-Way Sharded Behavioral Rate-Anomaly Tracker**: Cache-line-aligned (`#[repr(align(128))]`) shards keyed by `XxHash3_64` over client IP with a monotonic `OnceLock` clock anchor (zero `SystemTime::now()` syscalls) and bounded per-shard storage.
- **Enforcement Modes**: Supports `Block` (frozen HTTP/1.1 `403 Forbidden` / `429 Too Many Requests` wire responses plus `HEAD` and HTTP/2/HTTP/3 fallback), `TagHeader` (`X-Bot-Category`, `X-Bot-Score`, `X-Bot-Anomalies`), and `Monitor`.
- **Zero-Future Synchronous Fast Path**: Implements `ServerHook::try_handle_sync` at request middleware priority `-123`, avoiding async state-machine construction on uninitialized, exempted, allowed, tagged, and monitored requests.
- **32-Stripe Lock-Free Atomic Telemetry**: Cache-line-aligned counter stripes eliminating cross-core false sharing.

## Quick Start

```rust
use hyperlane_plugin_bot_guard::{BotGuardConfig, BotGuardPlugin};

let config: BotGuardConfig = BotGuardConfig::default();
let _engine = BotGuardPlugin::init(config).expect("valid bot guard config");
```

## License

MIT
