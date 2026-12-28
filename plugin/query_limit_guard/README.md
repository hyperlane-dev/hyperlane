# `hyperlane-plugin-query-limit-guard`

Zero-allocation hot-path enterprise OWASP HTTP Query-String and HTTP Parameter Pollution (HPP) DoS Guard middleware for [Hyperlane](../../README.md).

## Features

- **Single-Pass Zero-Allocation Query Scanner**: Enforces `max_query_bytes`, `max_param_count`, `max_key_bytes`, `max_value_bytes`, and bracket nesting depth (`a[b][c]`) on both parsed Hyperlane `RequestQuerys` and standalone raw query strings (`QueryLimitGuardEngine::validate_raw_query`).
- **OWASP HTTP Parameter Pollution (HPP) Defense**: Supports `DuplicateKeyPolicy::Allow`, `DuplicateKeyPolicy::Reject`, and `DuplicateKeyPolicy::AllowListedOnly`, backed by a stack-allocated 64-slot `XxHash3_64` open-addressed hash table (zero heap allocations for typical requests, seamless overflow fallback).
- **Forbidden & Required Key Enforcement**: Enforces configurable `forbidden_keys` denylists (with 64-bit length bitmask prefiltering) and `required_keys` presence checks (stack `u64` bitmask for up to 64 keys).
- **SIMD & SWAR Smuggling Defense**: ARM64 NEON, x86_64 SSE2/SSSE3 (compile-time feature gated), and 8-byte SWAR scanners reject C0 control characters, `NUL`, bare `CR`/`LF`, `DEL`, and malformed or truncated `%XX` percent-encoding sequences.
- **Segment-Bounded Path Overrides & Exclusions**: Longest-prefix-first `QueryLimitPathRule` overrides with a 256-bit prefilter mask, plus exact and prefix path exclusions.
- **Monitor-Only Audit & Status Header**: Supports dry-run `monitor_only` auditing and optional `X-Query-Guard-Status` (`allowed` / `monitored` / `rejected` / `bypassed`) response headers with keep-alive `String` buffer reuse.
- **Frozen HTTP/1.1 Wire Frames & H2/H3 Fallback**: Pre-baked HTTP/1.1 `400 Bad Request`, `414 URI Too Long`, and `422 Unprocessable Entity` full and `HEAD` wire frames with structured JSON fallback for HTTP/2 and HTTP/3.
- **Zero-Future Synchronous Hooks & Telemetry**: Auto-registers `#[request_middleware(-183)]` and `#[response_middleware(-91)]` with `try_handle_sync` fast paths, keep-alive `Context` slot reuse, five enterprise presets (`strict_api`, `hpp_reject_duplicates`, `search_lenient`, `gateway_edge`, `monitor_audit`), and 32-stripe 128-byte cache-line-aligned atomic telemetry.

## Quick Start

```rust
use hyperlane::*;
use hyperlane_plugin_query_limit_guard::*;

let config: QueryLimitGuardConfig = QueryLimitGuardConfig::strict_api()
    .with_forbidden_key("__proto__")
    .with_path_rule(
        QueryLimitPathRule::new("/api/search")
            .with_max_param_count(128)
            .with_duplicate_policy(DuplicateKeyPolicy::Allow),
    )
    .with_excluded_path("/healthz");

let _ = QueryLimitGuardPlugin::init(config);
```

## Presets

| Preset                    | Query Bytes | Params | Key / Value | Nesting Depth | HPP Policy        | Mode / Header                         |
| :------------------------ | :---------: | :----: | :---------: | :-----------: | :---------------- | :------------------------------------ |
| `strict_api()`            |    2048     |   32   |  64 / 512   |       3       | `Reject`          | Enforce + `X-Query-Guard-Status`      |
| `hpp_reject_duplicates()` |    4096     |   64   | 128 / 1024  |       4       | `Reject`          | Enforce                               |
| `search_lenient()`        |    8192     |  128   | 128 / 2048  |       6       | `Allow`           | Enforce                               |
| `gateway_edge()`          |    4096     |   48   |  96 / 1024  |       4       | `AllowListedOnly` | Enforce + `X-Query-Guard-Status`      |
| `monitor_audit()`         |    2048     |   32   |  64 / 512   |       3       | `Reject`          | Monitor-Only + `X-Query-Guard-Status` |
