# hyperlane-plugin-clickjacking-guard

Zero-allocation hot-path enterprise OWASP Clickjacking and UI Redressing defense middleware for Hyperlane.

## Features

- **Request-Phase Frame-Embedding Guard**: Inspects `Sec-Fetch-Dest` (`iframe`, `frame`, `embed`, `object`), `Sec-Fetch-Site` (`cross-site`, `same-site`, `same-origin`, `none`), `Origin`, `Referer`, and `Host` in a single small-map linear pass. Blocks unauthorized cross-site framing requests before handler execution with frozen HTTP/1.1 `403` wire frames (full + `HEAD`) and HTTP/2/HTTP/3 fallback, or records violations in `monitor_only` / `ReportOnly` modes.
- **Response-Phase `X-Frame-Options` & `Content-Security-Policy: frame-ancestors`**: Supports `Deny`, `SameOrigin`, `AllowOrigins(Vec<String>)` (with pre-validated exact and wildcard origins and optional legacy `ALLOW-FROM` compatibility), `ReportOnly` (`Content-Security-Policy-Report-Only` + `report-to`), and `Disabled` policies.
- **Smart Stack CSP Merging & Branchless HTML Filter**: Appends or replaces `frame-ancestors` inside existing `Content-Security-Policy` headers using a stack `MaybeUninit` buffer (respecting `overwrite_existing`), and supports optional `html_only` gating via branchless packed `u64` matching for `text/html` and `application/xhtml+xml`.
- **Segment-Bounded Path Rules & Curated Presets**: Longest-prefix-first `ClickjackingPathRule` overrides (for example allowing partner origins under `/embed` while enforcing `Deny` under `/admin`), `excluded_paths`/`excluded_prefixes` accelerated by 256-bit first-byte prefilter masks, and presets (`StrictDeny`, `SameOriginDefault`, `PartnerEmbed`, `AuditReportOnly`, `Disabled`).
- **Zero-Future Sync Hooks, Keep-Alive Reuse & Telemetry**: Registers at `#[request_middleware(-145)]` and `#[response_middleware(-21)]`, reuses `ClickjackingGuardSummary` slots on keep-alive connections, optionally emits `X-Clickjacking-Guard` diagnostic headers, and exports 32-stripe 128-byte-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane_plugin_clickjacking_guard::{
    ClickjackingGuardConfig, ClickjackingGuardPlugin, ClickjackingGuardPreset,
    ClickjackingPathRule, ClickjackingPolicy,
};

let config = ClickjackingGuardConfig::from_preset(ClickjackingGuardPreset::SameOriginDefault)
    .with_path_rule(
        ClickjackingPathRule::new("/embed")
            .with_policy(ClickjackingPolicy::AllowOrigins(vec![
                "https://partner.example.com".to_owned(),
            ])),
    )
    .with_path_rule(ClickjackingPathRule::new("/admin").with_policy(ClickjackingPolicy::Deny));
let _engine = ClickjackingGuardPlugin::init(config).expect("valid clickjacking-guard config");
```
