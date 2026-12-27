# hyperlane-plugin-cookie-prefix-guard

Enterprise RFC 6265bis Cookie Prefix Security (`__Host-` / `__Secure-`) and outbound `Set-Cookie` attribute hardening middleware plugin for Hyperlane.

## Features

- **Inbound Cookie Prefix & Syntax Guard (`#[request_middleware(-142)]`)**:
  - Scans inbound `Cookie` headers with 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), and 8-byte SWAR semicolon/equals/control-character scanning.
  - Detects spoofed `__Host-*` and `__Secure-*` cookies arriving over insecure plain HTTP (`Block` with frozen HTTP/1.1 `400 Bad Request` wire frame + HTTP/2, HTTP/3, and `HEAD` fallback, `Strip` violating cookies, or `AuditOnly`).
  - Detects malformed cookie syntax (empty names, invalid RFC 6265 token bytes) and control-character (`CTL`) injection.
  - Stashes and reuses per-request inspection state (`CookiePrefixState`) inside keep-alive `Context` slots.
- **Outbound `Set-Cookie` RFC 6265bis Enforcement & Hardening (`#[response_middleware(-24)]`)**:
  - Zero-allocation fast path when a response contains no `Set-Cookie` headers (single lookup, 0 allocations).
  - Enforces RFC 6265bis invariants on `__Host-*` (`Secure`, `Path=/`, no `Domain=`) and `__Secure-*` (`Secure`) in `AutoHarden`, `RejectStrip`, or `AuditOnly` mode.
  - Supports global attribute hardening defaults (`enforce_http_only`, `enforce_secure`, `default_same_site`: `Lax`, `Strict`, `None` — automatically ensuring `Secure` whenever `SameSite=None` is present or injected).
  - Normalizes modified `Set-Cookie` headers on a stack buffer and leaves already-compliant headers untouched.
- **Path Rules, Presets & 32-Stripe Telemetry**:
  - Segment-bounded `Exact` and longest-prefix `Prefix` path overrides (`Enforce`, `Bypass`, `RequestOnly`, `ResponseOnly`, `AuditOnly`).
  - Curated presets (`StrictRfc6265bis`, `AutoHardenAll`, `AuditOnly`, `Disabled`), zero-future `ServerHook::try_handle_sync` fast paths on both hooks, and 32 cache-line-aligned (`#[repr(align(128))]`) atomic telemetry stripes.

## Usage

```rust
use hyperlane::Server;
use hyperlane_plugin_cookie_prefix_guard::{
    CookiePrefixGuardConfig, CookiePrefixGuardPlugin, CookiePrefixPreset,
};

let config: CookiePrefixGuardConfig =
    CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis);
let _engine = CookiePrefixGuardPlugin::init(config)?;

let mut server: Server = Server::default();
let _control = server.run().await?;
```
