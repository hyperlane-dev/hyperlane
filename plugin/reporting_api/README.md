# hyperlane-plugin-reporting-api

Zero-allocation hot-path W3C Reporting API v1 (`Reporting-Endpoints`), Network Error Logging (`NEL`), and browser security/violation report collector middleware for Hyperlane.

## Features

- Typed `ReportingEndpoint` with RFC 8941 Structured Field key validation and 16-byte NEON/SSE2 + 8-byte SWAR HTTPS/CRLF URL sanitization, precompiled into frozen `Reporting-Endpoints` headers.
- Typed `NelConfig` with `Standard`, `StrictSecurity`, and `Disabled` presets precompiled once into frozen JSON `NEL` headers.
- Optional built-in report ingestion endpoint (`POST /_reports`) supporting `application/reports+json` batches and legacy `application/csp-report` payloads with `max_body_bytes` enforcement, frozen HTTP/1.1 `204`/`400`/`405`/`413`/`415` wire buffers, bounded ring-buffer storage of `BrowserReport` summaries, and `ReportSink` callback export for SIEM/metrics pipelines.
- `only_on_https` secure-context guard, `skip_if_present`, longest-prefix segment-bounded `ReportingPathRule` overrides, zero-future `ServerHook::try_handle_sync` fast paths (`-64` request / `-43` response), and 32-stripe `#[repr(align(128))]` lock-free atomic telemetry.

## License

Licensed under the MIT License. See the workspace [LICENSE](../../LICENSE) file for details.
