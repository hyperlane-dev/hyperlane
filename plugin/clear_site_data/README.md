# hyperlane-plugin-clear-site-data

Zero-allocation hot-path W3C `Clear-Site-Data` header middleware plugin for [`hyperlane`](../../README.md) supporting enterprise logout, session revocation, account deletion, and security incident containment.

## Features

- **Typed W3C Directive Bitflags & Frozen Table**: Full typed support for `ClearSiteDataDirective` (`Cache`, `Cookies`, `Storage`, `ExecutionContexts`, `ClientHints`, `Wildcard`) backed by an `O(1)` 32-entry static header lookup table, plus built-in presets (`Logout`, `FullReset`, `CacheOnly`, `SessionOnly`, `Custom`) and SIMD-validated custom directive tokens.
- **Exact & Longest-Prefix Rule Engine**: `O(1)` exact-path and segment-bounded longest-prefix `ClearSiteDataPathRule` matching with HTTP method bitmask filters (`POST /auth/logout` -> `Logout`, `DELETE /account` -> `FullReset`), optional query parameter and request header trigger conditions, and path exclusions.
- **W3C Safety Guards & Header Merging**: Enforces `only_on_success` (`2xx`/`3xx` responses so failed logouts never clear client data), `only_on_https` (W3C §3.1 secure-context guard with optional trusted proxy header and localhost support), `skip_if_present`, and `Replace` or deduplicated 512-byte stack-buffered `Append` mode.
- **Dynamic Per-Request Imperative Triggers**: Application handlers can trigger clearing dynamically via `ClearSiteDataPlugin::trigger_clear`, `ClearSiteDataPlugin::trigger_preset`, `ClearSiteDataPlugin::trigger_raw`, and `ClearSiteDataPlugin::clear_all`.
- **16-Byte SIMD Validation, Sync Fast Paths & Telemetry**: Compile-time NEON (`aarch64`), SSE2 (`x86_64`), and 8-byte SWAR directive/header validation, zero-future `ServerHook::try_handle_sync` fast paths on both hooks (`-63` request / `-42` response), and 32-stripe `#[repr(align(128))]` lock-free atomic telemetry.

## Middleware Order

- `ClearSiteDataRequestHook`: `#[request_middleware(-63)]`
- `ClearSiteDataResponseHook`: `#[response_middleware(-42)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.
