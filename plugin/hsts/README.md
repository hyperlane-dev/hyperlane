<div align="center">

<img src="https://devhub.vip/pages/docs/img/hyperlane.png" alt="hyperlane-plugin-hsts logo" height="120">

# hyperlane-plugin-hsts

**Zero-Allocation HTTP Strict-Transport-Security (RFC 6797), HTTPS Redirect & Alt-Svc HTTP/3 Middleware for Hyperlane**

[![Crates.io Version](https://flat.badgen.net/crates/v/hyperlane-plugin-hsts)](https://crates.io/crates/hyperlane-plugin-hsts)
[![Docs.rs](https://img.shields.io/docsrs/hyperlane-plugin-hsts?style=flat-square)](https://docs.rs/hyperlane-plugin-hsts)
[![CI Status](https://img.shields.io/github/actions/workflow/status/hyperlane-dev/hyperlane/rust.yml?branch=master&style=flat-square&label=CI)](https://github.com/hyperlane-dev/hyperlane/actions/workflows/rust.yml)
[![Rust 2024](https://img.shields.io/badge/edition-2024-orange.svg?style=flat-square)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](../../LICENSE)

[Workspace Overview](../../README.md) · [Plugin Catalog](../README.md) · [API Docs](https://docs.rs/hyperlane-plugin-hsts/latest/)

</div>

---

## Overview

`hyperlane-plugin-hsts` provides RFC 6797 HTTP Strict-Transport-Security (HSTS) header enforcement, HSTS Preload validation, proxy-aware HTTP-to-HTTPS upgrade redirection, and RFC 7838 `Alt-Svc` HTTP/3 advertisement for [`hyperlane`](../../README.md).

## Key Features

- **Precompiled Frozen HSTS Headers**: Compiles `Strict-Transport-Security` (`max-age=<secs>[; includeSubDomains][; preload]`) once at startup with `Standard` (1 year), `PreloadReady` (2 years + `includeSubDomains` + `preload`), and `Disable` (`max-age=0`) presets.
- **RFC 6797 §7.2 HTTPS Guard & Proxy-Aware Scheme Detection**: Supports direct HTTP/3 detection, explicit TLS context attributes (`hsts_is_tls`), and opt-in `X-Forwarded-Proto` / RFC 7239 `Forwarded` (`proto=https`) parsing under `trust_proxy_headers`.
- **Automatic HTTP-to-HTTPS Upgrade Redirects**: Emits `301 Moved Permanently` or `308 Permanent Redirect` via a stack-allocated frozen HTTP/1.1 wire builder (with HTTP/2, HTTP/3, HTTP/1.0, and `HEAD` fallback), configurable HTTPS port (omitting `:443`), host allowlist/denylist (`localhost`, `127.0.0.1`, `[::1]`), segment-bounded path exclusions (`/.well-known/acme-challenge`), and 16-byte NEON/SSE2 (+ 8-byte SWAR) host/path CRLF and open-redirect sanitization.
- **RFC 7838 `Alt-Svc` HTTP/3 Advertisement**: Optionally emits `Alt-Svc: h3=":443"; ma=86400` (or a custom validated value) on HTTPS responses to upgrade clients to HTTP/3.
- **Zero-Future Sync Fast Paths & 32-Stripe Telemetry**: Both `HstsRequestHook` (`#[request_middleware(-113)]`) and `HstsResponseHook` (`#[response_middleware(-48)]`) execute via `ServerHook::try_handle_sync` with 32 cache-line-aligned atomic telemetry stripes (`hsts_applied`, `alt_svc_applied`, `redirected`, `monitored_plaintext`, `excluded_host`, `excluded_path`, `skipped`).

## Middleware Priorities

- `HstsRequestHook`: `#[request_middleware(-113)]`
- `HstsResponseHook`: `#[response_middleware(-48)]`

## License

This project is licensed under the MIT License. See the [LICENSE](../../LICENSE) file for details.

## Contact

For inquiries, please contact the author at [root@devhub.vip](mailto:root@devhub.vip).
