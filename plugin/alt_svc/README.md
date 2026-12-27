# hyperlane-plugin-alt-svc

Zero-allocation hot-path RFC 7838 HTTP Alternative Services (`Alt-Svc` and `Alt-Used`) middleware plugin for Hyperlane.

## Features

- **Full RFC 7838 `Alt-Svc` Advertising**: Precompiles single-entry (`h3=":443"; ma=86400`), persistent (`h3=":443"; ma=2592000; persist=1`), multi-entry (`h3=":443"; ma=86400, h3-29=":443"; ma=86400`), and `clear` directives into frozen `Arc<str>` values at compile time.
- **Curated Presets**: Includes `Http3Standard`, `Http3Persistent`, `ClearAltSvc`, and `Disabled` presets via `AltSvcConfig::from_preset`.
- **Segment-Bounded Path Rules**: `O(1)` exact-path lookup and longest-prefix segment-bounded overrides supporting custom alternative services, `clear`, or per-path suppression.
- **Smart Conditional Emission**: Supports `skip_if_present`, `skip_on_h3` (automatic HTTP/3 request detection), `only_on_tls` (TLS/HTTPS/HTTP/3 or `X-Forwarded-Proto: https`), and `only_on_success` (`2xx`/`3xx`).
- **SIMD `Alt-Used` Authority Validator & Optional `421` Guard**: Validates inbound `Alt-Used` (`host[:port]` and bracketed IPv6 `[addr]:port`) via 16-byte NEON (`aarch64`) / 16-byte SSE2 (`x86_64`) / 8-byte SWAR scanning. Optional `ReportOnly` or `Enforce` host allowlist guard with a pre-baked frozen HTTP/1.1 `421 Misdirected Request` wire frame plus HTTP/2, HTTP/3, and `HEAD` fallback.
- **Zero-Future Synchronous Hooks & 32-Stripe Telemetry**: Both `AltSvcRequestHook` (`#[request_middleware(-135)]`) and `AltSvcResponseHook` (`#[response_middleware(-31)]`) execute synchronously via `ServerHook::try_handle_sync` with keep-alive `Context` slot reuse and 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Usage

```rust
use hyperlane::Server;
use hyperlane_plugin_alt_svc::{AltSvcConfig, AltSvcPlugin, AltSvcPreset};

let config: AltSvcConfig = AltSvcConfig::from_preset(AltSvcPreset::Http3Standard);
let _engine = AltSvcPlugin::init(config)?;

let mut server: Server = Server::default();
let _control = server.run().await?;
```
